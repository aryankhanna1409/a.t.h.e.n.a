"""Turns one cell's KPIs into model inputs.

Every cell has its own normal level (a busy downtown cell carries more users
than a suburban one), so each metric is standardised against the cell's own
first hour ("calibration window"). Two views are built from that:

- `standardised`: the whole series in units of calibration standard deviations
  (input to the GRU, which learns how normal traffic moves minute to minute);
- `residuals`: the gap between each value and the trailing 60-minute mean,
  which removes the slow daily trend (input to the Isolation Forest).
"""

from __future__ import annotations

import numpy as np

from app.simulation.metrics import METRIC_NAMES

CALIBRATION_MINUTES = 60
TREND_MINUTES = 60
FEATURES: tuple[str, ...] = METRIC_NAMES


def cell_matrix(metrics: dict[str, np.ndarray]) -> np.ndarray:
    """(minutes, n_features) matrix in FEATURES order."""
    return np.stack([np.asarray(metrics[m], dtype=float) for m in FEATURES], axis=1)


def standardise(matrix: np.ndarray) -> np.ndarray:
    calib = matrix[:CALIBRATION_MINUTES]
    mean = calib.mean(axis=0)
    std = calib.std(axis=0)
    std = np.where(std < 1e-6, 1.0, std)
    return (matrix - mean) / std


def residuals(std_matrix: np.ndarray) -> np.ndarray:
    """Value minus trailing mean of the previous TREND_MINUTES points (0 for the first point)."""
    csum = np.vstack([np.zeros((1, std_matrix.shape[1])), np.cumsum(std_matrix, axis=0)])
    out = np.zeros_like(std_matrix)
    for t in range(1, len(std_matrix)):
        lo = max(0, t - TREND_MINUTES)
        out[t] = std_matrix[t] - (csum[t] - csum[lo]) / (t - lo)
    return out
