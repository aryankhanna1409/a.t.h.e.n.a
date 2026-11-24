#!/usr/bin/env python3
"""Trains ATHENA's learned detectors on simulated healthy traffic.

    backend/.venv/bin/python scripts/train_ml.py            # needs requirements-ml.txt

1. Simulate healthy networks with many different seeds (each seed gives every
   cell a different size, load and daily pattern).
2. Isolation Forest: fit on the de-trended KPI residuals of every minute.
3. GRU: learn to forecast each cell's next minute from the previous 30.
4. Calibrate: on separate held-out healthy runs, set each detector's threshold
   to the 99.9th percentile of its score.
5. Save iforest.joblib, gru.npz and meta.json to backend/app/ml/models/.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

import joblib  # noqa: E402
import torch  # noqa: E402
from sklearn.ensemble import IsolationForest  # noqa: E402

from app.ml.detector import MODEL_DIR, MLDetector  # noqa: E402
from app.ml.features import CALIBRATION_MINUTES, FEATURES, cell_matrix, residuals, standardise  # noqa: E402
from app.ml.gru import WINDOW, NumpyGRU, sliding_windows  # noqa: E402
from app.simulation import Scenario, simulate  # noqa: E402

PERCENTILE = 99.9


def healthy_cells(seeds: range, minutes: int) -> list[np.ndarray]:
    """Standardised (minutes, F) matrices, one per cell per seed."""
    out = []
    for seed in seeds:
        result = simulate(Scenario(name="healthy", seed=seed, minutes=minutes, background_events=False))
        out += [standardise(cell_matrix(result.metrics[c])) for c in result.metrics]
    return out


class GRUForecaster(torch.nn.Module):
    def __init__(self, n_features: int, hidden: int) -> None:
        super().__init__()
        self.gru = torch.nn.GRU(n_features, hidden, batch_first=True)
        self.head = torch.nn.Linear(hidden, n_features)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        _, h = self.gru(x)
        return self.head(h[-1])


def train_gru(cells: list[np.ndarray], hidden: int, epochs: int, seed: int) -> dict[str, np.ndarray]:
    torch.manual_seed(seed)
    x = np.concatenate([sliding_windows(c) for c in cells]).astype(np.float32)
    y = np.concatenate([c[WINDOW:] for c in cells]).astype(np.float32)
    model = GRUForecaster(len(FEATURES), hidden)
    opt = torch.optim.Adam(model.parameters(), lr=3e-3)
    xt, yt = torch.from_numpy(x), torch.from_numpy(y)
    gen = torch.Generator().manual_seed(seed)
    for epoch in range(epochs):
        perm = torch.randperm(len(xt), generator=gen)
        total = 0.0
        for i in range(0, len(xt), 512):
            idx = perm[i:i + 512]
            loss = torch.nn.functional.mse_loss(model(xt[idx]), yt[idx])
            opt.zero_grad()
            loss.backward()
            opt.step()
            total += loss.item() * len(idx)
        print(f"  GRU epoch {epoch + 1:2d}/{epochs}: train MSE {total / len(xt):.4f}")
    state = {k.removeprefix("gru."): v.detach().numpy() for k, v in model.state_dict().items()}
    return state


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--train-seeds", type=int, default=40)
    ap.add_argument("--val-seeds", type=int, default=15)
    ap.add_argument("--minutes", type=int, default=360)
    ap.add_argument("--hidden", type=int, default=32)
    ap.add_argument("--epochs", type=int, default=12)
    ap.add_argument("--out", type=Path, default=MODEL_DIR)
    args = ap.parse_args()
    t0 = time.time()

    train = healthy_cells(range(1000, 1000 + args.train_seeds), args.minutes)
    val = healthy_cells(range(5000, 5000 + args.val_seeds), args.minutes)
    print(f"healthy training data: {len(train)} cell-series ({sum(len(c) for c in train)} cell-minutes); "
          f"validation: {len(val)} cell-series")

    print("Isolation Forest ...")
    res_train = np.concatenate([residuals(c)[CALIBRATION_MINUTES:] for c in train])
    iforest = IsolationForest(n_estimators=200, max_samples=4096, random_state=7).fit(res_train)

    print("GRU forecaster ...")
    gru_state = train_gru(train, args.hidden, args.epochs, seed=7)
    gru = NumpyGRU(gru_state)
    err_train = np.concatenate([c[WINDOW:] - gru.predict_windows(sliding_windows(c)) for c in train])
    gru_error_std = np.maximum(err_train.std(axis=0), 1e-3)

    print("calibrating thresholds on held-out healthy runs ...")
    if_val = np.concatenate([-iforest.score_samples(residuals(c)[CALIBRATION_MINUTES:]) for c in val])
    gru_val = np.concatenate([np.sqrt(np.mean(((c[WINDOW:] - gru.predict_windows(sliding_windows(c)))
                                               / gru_error_std) ** 2, axis=1)) for c in val])
    meta = {
        "trained_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "features": list(FEATURES),
        "training": {"train_seeds": [1000, 1000 + args.train_seeds - 1],
                     "validation_seeds": [5000, 5000 + args.val_seeds - 1],
                     "cell_series": len(train), "cell_minutes": int(sum(len(c) for c in train)),
                     "gru_hidden": args.hidden, "gru_epochs": args.epochs, "gru_window": WINDOW,
                     "iforest_trees": 200, "threshold_percentile": PERCENTILE},
        "iforest_threshold": float(np.percentile(if_val, PERCENTILE)),
        "gru_threshold": float(np.percentile(gru_val, PERCENTILE)),
        "gru_error_std": gru_error_std.tolist(),
    }
    args.out.mkdir(parents=True, exist_ok=True)
    joblib.dump(iforest, args.out / "iforest.joblib", compress=3)
    np.savez_compressed(args.out / "gru.npz", **gru_state)

    # Episode-level false alarms on the held-out healthy runs.
    det = MLDetector(iforest, gru, meta)
    fp = {"isolation_forest": 0, "gru": 0}
    for seed in range(5000, 5000 + args.val_seeds):
        r = simulate(Scenario(name="healthy", seed=seed, minutes=args.minutes, background_events=False))
        for c in r.metrics:
            for a in det.detect_cell(c, r.scenario.topology.node_of(c), r.epochs, r.metrics[c]):
                fp[a.detector] += 1
    meta["validation_false_alarm_episodes"] = fp
    meta["validation_cell_hours"] = round(len(val) * (args.minutes - CALIBRATION_MINUTES) / 60, 1)
    (args.out / "meta.json").write_text(json.dumps(meta, indent=2) + "\n")
    print(f"thresholds: iforest {meta['iforest_threshold']:.4f}, gru {meta['gru_threshold']:.4f}")
    print(f"false-alarm episodes on {meta['validation_cell_hours']} healthy cell-hours: {fp}")
    print(f"saved to {args.out} in {time.time() - t0:.0f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
