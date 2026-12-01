from flask import Flask, request, jsonify
import joblib
import numpy as np
import pandas as pd
import os
import traceback

app = Flask(__name__)

MODEL_BASE = "/models"

ASSET_CRITICALITY = {
    "domain_controller": 1.0,
    "database_server":   1.0,
    "payment_api":       1.0,
    "auth_service":      1.0,
    "web_server":        0.8,
    "user_api":          0.8,
    "internal_api":      0.6,
    "public_api":        0.5,
    "workstation":       0.4,
    "guest":             0.1
}

MITRE_MAP = {
    "SSHBruteForce":          "T1110 - Brute Force",
    "PrivilegeEscalation":    "T1068 - Privilege Escalation",
    "DoS":                    "T1498 - Network DoS",
    "DDoS":                   "T1498 - Network DoS",
    "WebShell":               "T1505 - Web Shell",
    "AnomalousAccess":        "T1078 - Valid Accounts",
    "SuspiciousBehavior":     "T1055 - Process Injection",
    "APIAbuse":               "T1499 - Endpoint DoS",
    "CredentialStuffing":     "T1110 - Brute Force",
    "SessionHijacking":       "T1563 - Session Hijacking",
    "SensitiveDataExposure":  "T1213 - Data from Repositories",
    "ErrorRateFuzzing":       "T1190 - Exploit Public App",
    "PortScan":               "T1046 - Network Service Scan",
    "Reconnaissance":         "T1595 - Active Scanning",
    "Backdoor":               "T1543 - Create System Service",
    "Exploits":               "T1203 - Exploitation",
    "Shellcode":              "T1059 - Command Execution",
    "Worms":                  "T1091 - Replication via Media",
    "Fuzzers":                "T1190 - Exploit Public App",
    "Generic":                "T1190 - Exploit Public App",
    "Analysis":               "T1595 - Active Scanning",
    "Infiltration":           "T1078 - Valid Accounts",
    "FTP-Patator":            "T1110 - Brute Force",
    "SSH-Patator":            "T1110 - Brute Force",
    "Web Attack Brute Force": "T1110 - Brute Force",
    "Web Attack Sql Injection":"T1190 - SQL Injection",
    "Web Attack XSS":         "T1059 - XSS",
    "SQL_INJECTION":          "T1190 - SQL Injection",
    "BULK_EXPORT":            "T1005 - Data from Local System",
    "DB_BRUTE_FORCE":         "T1110 - Brute Force",
    "OFF_HOURS_ACCESS":       "T1078 - Valid Accounts",
    "SCHEMA_DESTRUCTION":     "T1485 - Data Destruction",
    "GENERIC_ANOMALY":        "T1078 - Valid Accounts",
    "MALICIOUS":              "T1204 - User Execution",
    "SUSPICIOUS":             "T1055 - Process Injection",
    "BENIGN":                 "None"
}

print("[NEXUZSOC] Loading all domain models...")
models = {}

def load_domain(domain):
    try:
        xgb      = joblib.load(f"{MODEL_BASE}/{domain}/{domain}_xgboost.pkl")
        le       = joblib.load(f"{MODEL_BASE}/{domain}/{domain}_label_encoder.pkl")
        features = joblib.load(f"{MODEL_BASE}/{domain}/{domain}_features.pkl")
        iso_path = f"{MODEL_BASE}/{domain}/{domain}_isolation_forest.pkl"
        iso      = joblib.load(iso_path) if os.path.exists(iso_path) else None
        models[domain] = {
            "xgb": xgb, "le": le,
            "features": features, "iso": iso
        }
        iso_status = "XGB+IF" if iso else "XGB only"
        print(f"  [OK] {domain} loaded — {iso_status} — {len(features)} features")
    except Exception as e:
        print(f"  [WARN] {domain} model failed: {e}")

for domain in ["server", "application", "network", "database", "client"]:
    load_domain(domain)

print(f"[NEXUZSOC] {len(models)} domain models ready")

def compute_risk(xgb_label, xgb_score, if_score, asset_type="workstation"):
    asset     = ASSET_CRITICALITY.get(asset_type, 0.4)
    is_attack = 0.0 if xgb_label == "BENIGN" else 1.0
    score     = (
        (0.4 * xgb_score * (1 + is_attack)) +
        (0.3 * if_score) +
        (0.2 * asset)
    )
    score = min(score, 1.0)
    if if_score > 0.90:
        score = max(score, 0.82)
    if xgb_label == "BENIGN" and if_score < 0.5:
        score = score * 0.4
    return round(score, 4)

def get_action(risk):
    if risk >= 0.8:   return "ESCALATE"
    elif risk >= 0.6: return "FLAG"
    elif risk >= 0.4: return "MONITOR"
    else:             return "DISCARD"

@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status":        "running",
        "models_loaded": list(models.keys()),
        "total_domains": len(models)
    })

@app.route("/score", methods=["POST"])
def score():
    try:
        event      = request.json
        domain     = event.get("source_type", "server")
        asset_type = event.get("asset_type", "workstation")

        if domain not in models:
            return jsonify({
                "error":      f"No model for domain: {domain}",
                "risk_score": 0.0,
                "action":     "DISCARD"
            }), 200

        m        = models[domain]
        features = m["features"]

        vec = {f: event.get(f, 0) for f in features}
        df  = pd.DataFrame([vec])[features]

        xgb_proba = m["xgb"].predict_proba(df)[0]
        xgb_index = np.argmax(xgb_proba)
        xgb_label = m["le"].classes_[xgb_index]
        xgb_score = float(xgb_proba[xgb_index])

        if m["iso"] is not None:
            if_raw   = m["iso"].decision_function(df)[0]
            if_score = float(np.clip(1 - (if_raw + 0.5), 0, 1))
        else:
            if_score = 0.5

        risk   = compute_risk(xgb_label, xgb_score, if_score, asset_type)
        action = get_action(risk)
        mitre  = MITRE_MAP.get(xgb_label, "T1078 - Valid Accounts")

        return jsonify({
            "domain":     domain,
            "prediction": xgb_label,
            "xgb_score":  round(xgb_score, 4),
            "if_score":   round(if_score, 4),
            "risk_score": risk,
            "mitre_tag":  mitre,
            "action":     action,
            "escalate":   risk >= 0.8
        })

    except Exception as e:
        return jsonify({
            "error":      str(e),
            "trace":      traceback.format_exc(),
            "risk_score": 0.0,
            "action":     "DISCARD"
        }), 500

if __name__ == "__main__":
    print("[NEXUZSOC] Scoring engine starting on port 5000")
    app.run(host="0.0.0.0", port=5000, debug=False)
