"""Learned anomaly detectors (Isolation Forest + GRU forecaster).

They sit next to the interpretable statistical detectors in `app.analytics`:
the statistical detectors look at one metric at a time, the learned ones look
at all KPIs of a cell together, so they catch combinations that are unusual
even when no single metric crosses its own threshold.
"""

from app.ml.detector import MLAnomaly, MLDetector, load_detector

__all__ = ["MLAnomaly", "MLDetector", "load_detector"]
