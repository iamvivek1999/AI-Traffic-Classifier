"""
live_predict.py — Loads saved model artifacts and exposes predict_flow().

Feature contract is loaded from models/feature_names.json — the authoritative
ordered list written by preprocess.py at training time. This guarantees that
live features are always aligned with what the scaler and model expect.
"""

import os
import json
import logging
import joblib
import numpy as np
import pandas as pd

logger = logging.getLogger("live_predict")

# ─────────────────────────────────────────────
# Resolve paths relative to this file's location
# ─────────────────────────────────────────────
_BASE       = os.path.dirname(os.path.abspath(__file__))
_MODELS_DIR = os.path.join(_BASE, "models")

# ─────────────────────────────────────────────
# Load feature contract (authoritative column order from training)
# ─────────────────────────────────────────────
_contract_path = os.path.join(_MODELS_DIR, "feature_names.json")
if not os.path.exists(_contract_path):
    raise FileNotFoundError(
        "models/feature_names.json not found. Re-run training to generate it.\n"
        f"Expected at: {_contract_path}"
    )

with open(_contract_path) as _f:
    MODEL_FEATURES: list[str] = json.load(_f)

logger.info(f"Loaded feature contract: {len(MODEL_FEATURES)} features from feature_names.json")

# ─────────────────────────────────────────────
# Load model artifacts once at import time
# ─────────────────────────────────────────────
model         = joblib.load(os.path.join(_MODELS_DIR, "traffic_model.pkl"))
scaler        = joblib.load(os.path.join(_MODELS_DIR, "scaler.pkl"))
label_encoder = joblib.load(os.path.join(_MODELS_DIR, "label_encoder.pkl"))

# ─────────────────────────────────────────────
# Print mapping check at startup
# ─────────────────────────────────────────────
print("\nLabel mapping:")
try:
    for i, cls_name in enumerate(label_encoder.classes_):
        print(f"  {i} -> {cls_name}")
except Exception as e:
    logger.warning(f"Failed to print label mapping: {e}")
print()


# ─────────────────────────────────────────────
# Validation helper
# ─────────────────────────────────────────────
def _validate_features(features: dict) -> None:
    """
    Checks that the incoming features dict contains exactly the columns
    the scaler/model was trained on. Raises descriptive errors on mismatch.
    """
    provided = set(features.keys())
    expected = set(MODEL_FEATURES)

    missing = expected - provided
    extra   = provided - expected

    if missing:
        raise ValueError(
            f"Feature mismatch — {len(missing)} MISSING feature(s):\n"
            f"  {sorted(missing)}\n"
            f"These must be present in the dict passed to predict_flow()."
        )
    if extra:
        # Extra keys are silently dropped after this check; warn only.
        logger.warning(
            f"predict_flow() received {len(extra)} extra key(s) that will be ignored:\n"
            f"  {sorted(extra)}"
        )


# ─────────────────────────────────────────────
# Public API
# ─────────────────────────────────────────────
def predict_flow(features: dict) -> tuple[str, float | None]:
    """
    Run inference on a single flow's numeric features.

    Args:
        features: dict whose keys are a superset of MODEL_FEATURES.
                  Extra keys (e.g. src_ip) are silently ignored.
                  Missing keys raise a ValueError with clear diagnostics.

    Returns:
        (label, confidence) where:
          label      — human-readable class string, e.g. "Benign" or "DoS attacks-LOIC-HTTP"
          confidence — float in [0, 1] (max class probability) if model supports
                       predict_proba, else None.
    """
    _validate_features(features)

    # Build a single-row DataFrame in exact training column order.
    df = pd.DataFrame([{col: features[col] for col in MODEL_FEATURES}])

    # Scale → clip float32 overflow → predict → decode label
    scaled = scaler.transform(df)
    float32_max = np.finfo(np.float32).max
    scaled = np.clip(scaled, -float32_max, float32_max)

    pred  = model.predict(scaled)[0]
    try:
        label = label_encoder.inverse_transform([pred])[0]
        label = str(label)
    except Exception:
        label = "Unknown"

    # Confidence: max class probability (available for RF, LR, MLP; not SVM/KNN by default)
    confidence: float | None = None
    if hasattr(model, "predict_proba"):
        try:
            proba      = model.predict_proba(scaled)[0]
            confidence = float(proba.max())
        except Exception:
            pass

    return str(label), confidence