import joblib
import os
import logging
from typing import Optional

logger = logging.getLogger(__name__)
MODELS_DIR = os.getenv("MODELS_DIR", "/app/models")

_registry: dict[str, dict] = {}

DOMAIN_FILES = {
    "server": {
        "xgb":      "server/server_xgboost.pkl",
        "iso":      "server/server_isolation_forest.pkl",
        "encoder":  "server/server_label_encoder.pkl",
        "features": "server/server_features.pkl",
        "if_feat":  "server/server_if_features.pkl",
    },
    "network": {
        "xgb":      "network/network_xgb_v1.pkl",
        "iso":      "network/network_iso_v1.pkl",
        "encoder":  "network/network_encoder_v1.pkl",
        "features": "network/network_features_v1.pkl",
        "if_feat":  None,
    },
    "database": {
        "xgb":      "database/database_xgb_v1.pkl",
        "iso":      "database/database_iso_v1.pkl",
        "encoder":  "database/database_encoder_v1.pkl",
        "features": "database/database_features_v1.pkl",
        "if_feat":  None,
    },
    "endpoint": {
        "xgb":      "endpoint/endpoint_xgb_v1.pkl",
        "iso":      "endpoint/endpoint_iso_v1.pkl",
        "encoder":  "endpoint/endpoint_encoder_v3.pkl",
        "features": "endpoint/endpoint_features_v3.pkl",
        "if_feat":  None,
    },
}

def _load(path: Optional[str]):
    if path is None:
        return None
    full = os.path.join(MODELS_DIR, path)
    if not os.path.exists(full):
        logger.warning(f"Model file not found — skipping: {full}")
        return None
    return joblib.load(full)

def load_all_models():
    for domain, files in DOMAIN_FILES.items():
        logger.info(f"Loading models for domain: {domain}")
        _registry[domain] = {
            "xgb":      _load(files.get("xgb")),
            "iso":      _load(files.get("iso")),
            "encoder":  _load(files.get("encoder")),
            "features": _load(files.get("features")),
            "if_feat":  _load(files.get("if_feat")),
        }
        loaded = [k for k, v in _registry[domain].items() if v is not None]
        logger.info(f"  {domain} → loaded: {loaded}")

def get_domain_models(domain: str) -> dict:
    if domain not in _registry:
        raise ValueError(f"Unknown domain: '{domain}'")
    m = _registry[domain]
    if m["xgb"] is None:
        raise RuntimeError(f"XGBoost model missing for domain: '{domain}'")
    return m
