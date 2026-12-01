import numpy as np
import pandas as pd
import logging
logger = logging.getLogger(__name__)

def _build_feature_df(features: list[str], data: dict) -> pd.DataFrame:
    """Build a single-row DataFrame using the model's expected feature list."""
    row = {}
    for f in features:
        val = data.get(f, 0)
        try:
            row[f] = float(val) if val is not None else 0.0
        except (ValueError, TypeError):
            row[f] = 0.0
    return pd.DataFrame([row])[features].astype(float)

def _xgb_predict(xgb_model, encoder, features: list[str], data: dict):
    """Returns (label_str, confidence_float)."""
    df    = _build_feature_df(features, data)
    proba = xgb_model.predict_proba(df)[0]
    idx   = int(np.argmax(proba))
    conf  = float(proba[idx])
    if encoder is not None:
        label = encoder.inverse_transform([idx])[0]
    else:
        label = str(idx)
    return label, conf

def _if_predict(iso_model, if_features: list[str], data: dict) -> float:
    if iso_model is None or if_features is None:
        return 0.0
    df    = _build_feature_df(if_features, data)
    score = iso_model.decision_function(df)[0]
    normalised = float(np.clip((-score + 0.5) / 1.0, 0.0, 1.0))
    is_anomaly = iso_model.predict(df)[0] == -1
    if is_anomaly and normalised < 0.82:
        normalised = 0.82
    return round(normalised, 4)

def run_inference(domain: str, models: dict, raw_data: dict) -> tuple[str, float, float]:
    features    = models["features"]
    if_features = models["if_feat"]
    label, xgb_score = _xgb_predict(
        models["xgb"],
        models["encoder"],
        features,
        raw_data,
    )
    if_score = _if_predict(
        models["iso"],
        if_features,
        raw_data,
    )
    if if_score > 0.90 and xgb_score < 0.82:
        logger.info(f"IF override triggered — domain={domain} if_score={if_score}")
    return label, xgb_score, if_score
