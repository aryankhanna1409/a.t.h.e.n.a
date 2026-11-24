"""GRU next-minute forecaster, with a NumPy forward pass for inference.

Training uses PyTorch (`scripts/train_ml.py`); the trained weights are saved as
a small .npz file and replayed here with plain NumPy, so the API server does
not need PyTorch installed. The forward pass is the standard GRU:

    z = sigmoid(W_z x + U_z h + b_z)        update gate
    r = sigmoid(W_r x + U_r h + b_r)        reset gate
    n = tanh(W_n x + b_in + r * (U_n h + b_hn))
    h = (1 - z) * n + z * h
"""

from __future__ import annotations

from pathlib import Path

import numpy as np

WINDOW = 30


def _sigmoid(x: np.ndarray) -> np.ndarray:
    out: np.ndarray = 1.0 / (1.0 + np.exp(-np.clip(x, -60.0, 60.0)))
    return out


class NumpyGRU:
    def __init__(self, weights: dict[str, np.ndarray]) -> None:
        self.w_ih = weights["weight_ih_l0"]   # (3H, F): reset, update, new (PyTorch order)
        self.w_hh = weights["weight_hh_l0"]   # (3H, H)
        self.b_ih = weights["bias_ih_l0"]
        self.b_hh = weights["bias_hh_l0"]
        self.w_out = weights["head.weight"]   # (F, H)
        self.b_out = weights["head.bias"]
        self.hidden = self.w_hh.shape[1]

    @classmethod
    def load(cls, path: Path) -> NumpyGRU:
        with np.load(path) as data:
            return cls({k: data[k] for k in data.files})

    def predict_windows(self, windows: np.ndarray) -> np.ndarray:
        """windows: (batch, WINDOW, F) -> next-minute prediction (batch, F)."""
        hdim = self.hidden
        h = np.zeros((windows.shape[0], hdim))
        for t in range(windows.shape[1]):
            gi = windows[:, t] @ self.w_ih.T + self.b_ih
            gh = h @ self.w_hh.T + self.b_hh
            r = _sigmoid(gi[:, :hdim] + gh[:, :hdim])
            z = _sigmoid(gi[:, hdim:2 * hdim] + gh[:, hdim:2 * hdim])
            n = np.tanh(gi[:, 2 * hdim:] + r * gh[:, 2 * hdim:])
            h = (1.0 - z) * n + z * h
        out: np.ndarray = h @ self.w_out.T + self.b_out
        return out


def sliding_windows(std_matrix: np.ndarray) -> np.ndarray:
    """(T, F) -> (T - WINDOW, WINDOW, F): window ending just before each target minute."""
    view = np.lib.stride_tricks.sliding_window_view(std_matrix, WINDOW, axis=0)  # (T-W+1, F, W)
    return np.transpose(view[:-1], (0, 2, 1))
