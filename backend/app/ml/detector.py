"""Runs the trained Isolation Forest and GRU on a cell and returns anomaly episodes.

Both models are trained only on healthy traffic. Each gives every minute a raw
score; the threshold is the 99.9th percentile of that score on held-out healthy
data, so on normal traffic roughly one minute in a thousand crosses it. A minute
is flagged when its score exceeds the threshold, and flagged minutes that are at
most MERGE_GAP minutes apart form one episode. Episodes shorter than
MIN_POINTS minutes are dropped as noise.

- Isolation Forest scores how easy a minute is to separate from normal minutes
  (an unusual mix of KPIs is isolated in few random splits).
- GRU scores how wrong its next-minute forecast was; the metrics with the
  largest forecast error are reported as the episode's top contributors.
"""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import numpy as np

from app.ml.features import CALIBRATION_MINUTES, FEATURES, cell_matrix, residuals, standardise
from app.ml.gru import WINDOW, NumpyGRU, sliding_windows

MODEL_DIR = Path(__file__).resolve().parent / "models"
MERGE_GAP = 2
MIN_POINTS = 3
DETECTORS = ("isolation_forest", "gru")


@dataclass(frozen=True)
class MLAnomaly:
    anomaly_id: str
    detector: str
    cell_id: str
    node_id: str
    start_epoch: int
    end_epoch: int
    points: int
    anomaly_score: float          # 0.5 at the threshold, towards 1 as the score grows
    top_metrics: tuple[str, ...] = field(default=())

    def to_dict(self) -> dict[str, Any]:
        return {"anomaly_id": self.anomaly_id, "detector": self.detector, "cell_id": self.cell_id,
                "node_id": self.node_id, "start_epoch": self.start_epoch, "end_epoch": self.end_epoch,
                "points": self.points, "anomaly_score": self.anomaly_score,
                "top_metrics": list(self.top_metrics)}


def _to_unit(ratio: float) -> float:
    return round(1.0 - math.pow(2.0, -ratio), 6) if ratio > 0 else 0.0


class MLDetector:
    def __init__(self, iforest: Any, gru: NumpyGRU, meta: dict[str, Any]) -> None:
        self.iforest = iforest
        self.gru = gru
        self.meta = meta
        self.gru_err_std = np.asarray(meta["gru_error_std"], dtype=float)

    # ---- per-minute scores -------------------------------------------------
    def score_cell(self, metrics: dict[str, np.ndarray]) -> dict[str, np.ndarray]:
        """Raw score / threshold per minute for each detector (NaN where not scored)."""
        std = standardise(cell_matrix(metrics))
        n = len(std)
        out: dict[str, np.ndarray] = {d: np.full(n, np.nan) for d in DETECTORS}
        contrib = np.zeros((n, len(FEATURES)))
        if n > CALIBRATION_MINUTES:
            res = residuals(std)[CALIBRATION_MINUTES:]
            raw = -self.iforest.score_samples(res)
            out["isolation_forest"][CALIBRATION_MINUTES:] = raw / self.meta["iforest_threshold"]
        if n > WINDOW + 1:
            pred = self.gru.predict_windows(sliding_windows(std))
            err = (std[WINDOW:] - pred) / self.gru_err_std
            out["gru"][WINDOW:] = np.sqrt(np.mean(err ** 2, axis=1)) / self.meta["gru_threshold"]
            contrib[WINDOW:] = np.abs(err)
        out["_contrib"] = contrib
        return out

    # ---- episodes ----------------------------------------------------------
    def detect_cell(self, cell_id: str, node_id: str, epochs: np.ndarray,
                    metrics: dict[str, np.ndarray]) -> list[MLAnomaly]:
        scores = self.score_cell(metrics)
        contrib = scores.pop("_contrib")
        found: list[MLAnomaly] = []
        for detector, ratio in scores.items():
            flagged = np.flatnonzero(np.nan_to_num(ratio) >= 1.0)
            groups: list[list[int]] = []
            for i in flagged:
                if groups and i - groups[-1][-1] <= MERGE_GAP:
                    groups[-1].append(int(i))
                else:
                    groups.append([int(i)])
            for g in groups:
                if len(g) < MIN_POINTS:
                    continue
                top: tuple[str, ...] = ()
                if detector == "gru":
                    mean_err = contrib[g].mean(axis=0)
                    top = tuple(FEATURES[k] for k in np.argsort(mean_err)[::-1][:3])
                key = f"{detector}|{cell_id}|{int(epochs[g[0]])}".encode()
                found.append(MLAnomaly(
                    anomaly_id="MLA-" + hashlib.sha256(key).hexdigest()[:12], detector=detector,
                    cell_id=cell_id, node_id=node_id, start_epoch=int(epochs[g[0]]),
                    end_epoch=int(epochs[g[-1]]), points=len(g),
                    anomaly_score=_to_unit(float(np.nanmax(ratio[g]))), top_metrics=top))
        return found

    def detect(self, cells: dict[str, tuple[str, np.ndarray, dict[str, np.ndarray]]]) -> list[MLAnomaly]:
        """cells: cell_id -> (node_id, epochs, metric -> values)."""
        out: list[MLAnomaly] = []
        for cell_id, (node_id, epochs, metrics) in cells.items():
            out += self.detect_cell(cell_id, node_id, epochs, metrics)
        out.sort(key=lambda a: (a.start_epoch, a.cell_id, a.detector))
        return out


@lru_cache(maxsize=1)
def load_detector(model_dir: Path = MODEL_DIR) -> MLDetector | None:
    """Loads the trained models; returns None when they (or scikit-learn) are unavailable."""
    meta_path = model_dir / "meta.json"
    if not meta_path.exists():
        return None
    try:
        import joblib  # type: ignore[import-untyped]
    except ImportError:
        return None
    meta = json.loads(meta_path.read_text())
    return MLDetector(joblib.load(model_dir / "iforest.joblib"), NumpyGRU.load(model_dir / "gru.npz"), meta)


def ml_enabled() -> bool:
    """Learned detectors run unless ATHENA_ML_DETECTORS=off."""
    import os
    return os.environ.get("ATHENA_ML_DETECTORS", "on").strip().lower() not in ("off", "0", "false", "no")


def corroborate(statistical: list[Any], learned: list[MLAnomaly]) -> list[Any]:
    """Adds a learned detector's name to every statistical episode it overlaps on the same cell."""
    from dataclasses import replace
    out = []
    for a in statistical:
        extra = {m.detector for m in learned
                 if m.cell_id == a.cell_id and m.start_epoch <= a.end_epoch and a.start_epoch <= m.end_epoch}
        out.append(replace(a, detectors=tuple(sorted(set(a.detectors) | extra))) if extra else a)
    return out
