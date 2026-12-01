from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from typing import Optional, Any
import logging

from model_loader import get_domain_models
from inference import run_inference
from risk_engine import compute_risk, get_action, get_mitre

logger = logging.getLogger(__name__)
router = APIRouter()

VALID_DOMAINS = {"server", "application", "network", "database", "endpoint"}


# ── Request schema ────────────────────────────────────────────────────────────
class PredictRequest(BaseModel):
    domain: str = Field(..., description="server | application | network | database | endpoint")
    asset_type: str = Field(default="workstation", description="Asset type for criticality scoring")
    threat_intel: str = Field(default="none", description="none | clean | new_domain | abuseipdb")

    # All possible feature fields — only the relevant ones are used per domain.
    # The inference layer picks only what the model's feature list expects.

    # ── server / endpoint ──
    source_type: Optional[str] = None
    failed_attempts: Optional[float] = None
    dst_port: Optional[int] = None
    hour_of_day: Optional[float] = None
    is_off_hours: Optional[int] = None
    is_night: Optional[int] = None
    processId: Optional[float] = None
    parentProcessId: Optional[float] = None
    userId: Optional[float] = None
    eventId: Optional[float] = None
    threadId: Optional[float] = None
    argsNum: Optional[float] = None
    returnValue: Optional[float] = None
    process_freq: Optional[float] = None
    process_is_rare: Optional[int] = None
    parent_freq: Optional[float] = None
    cmd_length: Optional[int] = None
    has_base64: Optional[int] = None
    has_powershell: Optional[int] = None
    has_admin_tools: Optional[int] = None
    pid_depth: Optional[int] = None

    # ── network ──
    duration: Optional[float] = None
    bytes_in: Optional[float] = None
    bytes_out: Optional[float] = None
    packets_in: Optional[float] = None
    packets_out: Optional[float] = None
    syn_flag: Optional[int] = None
    ack_flag: Optional[int] = None
    psh_flag: Optional[int] = None
    flow_iat_mean: Optional[float] = None
    protocol: Optional[str] = None
    pkt_rate: Optional[float] = None
    byte_rate: Optional[float] = None
    is_well_known_port: Optional[int] = None

    # ── database ──
    query_type: Optional[str] = None
    rows_returned: Optional[float] = None
    rows_exported: Optional[float] = None
    failed_logins: Optional[float] = None
    query_length: Optional[int] = None
    distinct_tables: Optional[int] = None
    query_volume_30m: Optional[float] = None
    bytes_transferred: Optional[float] = None
    is_admin_command: Optional[int] = None
    special_chars: Optional[int] = None
    has_union: Optional[int] = None
    has_or_true: Optional[int] = None
    has_sleep: Optional[int] = None
    has_drop: Optional[int] = None
    has_information_schema: Optional[int] = None

    # ── application ──
    http_method: Optional[str] = None
    status_code: Optional[int] = None
    url_length: Optional[int] = None
    param_count: Optional[int] = None
    error_rate: Optional[float] = None
    req_per_min: Optional[float] = None
    has_sql_pattern: Optional[int] = None
    has_xss_pattern: Optional[int] = None
    user_agent_length: Optional[int] = None
    is_authenticated: Optional[int] = None
    session_age: Optional[float] = None
    payload_size: Optional[float] = None

    class Config:
        extra = "allow"   # forward-compatible: unknown fields pass through


# ── Response schema ───────────────────────────────────────────────────────────
class PredictResponse(BaseModel):
    domain: str
    prediction: str
    xgb_score: float
    if_score: float
    risk_score: float
    mitre_tag: Optional[str]
    action: str
    escalate: bool


# ── Route ─────────────────────────────────────────────────────────────────────
@router.post("/predict", response_model=PredictResponse)
def predict(req: PredictRequest):
    if req.domain not in VALID_DOMAINS:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid domain '{req.domain}'. Must be one of: {sorted(VALID_DOMAINS)}"
        )

    try:
        models = get_domain_models(req.domain)
    except RuntimeError as e:
        raise HTTPException(status_code=503, detail=str(e))

    # Flatten request to dict so inference layer can pick any field
    raw_data = req.model_dump()

    try:
        label, xgb_score, if_score = run_inference(req.domain, models, raw_data)
    except Exception as e:
        logger.exception("Inference failed")
        raise HTTPException(status_code=500, detail=f"Inference error: {str(e)}")

    risk_score          = compute_risk(xgb_score, if_score, req.asset_type, req.threat_intel)
    action, escalate    = get_action(risk_score)
    mitre_tag           = get_mitre(label)

    return PredictResponse(
        domain=req.domain,
        prediction=label,
        xgb_score=round(xgb_score, 4),
        if_score=round(if_score, 4),
        risk_score=risk_score,
        mitre_tag=mitre_tag,
        action=action,
        escalate=escalate,
    )
