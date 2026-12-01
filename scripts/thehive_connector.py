import requests
import json
import time
import os
from datetime import datetime, timezone

ES_URL             = "http://localhost:9200"
THEHIVE_URL        = "http://localhost:9000"
API_KEY            = os.environ.get("THEHIVE_API_KEY", "")
POLL_INTERVAL      = 30
PROCESSED_IDS      = set()
ESCALATE_THRESHOLD = 0.75

HEADERS = {
    "Authorization": f"Bearer {API_KEY}",
    "Content-Type": "application/json"
}

MITRE_SEVERITY = {
    "T1110": 2, "T1498": 3, "T1190": 3,
    "T1068": 3, "T1505": 3, "T1078": 2,
    "T1046": 1, "T1595": 1, "T1543": 2,
    "T1203": 3, "T1059": 2, "T1091": 2,
    "T1499": 2, "T1563": 3, "T1213": 2,
    "T1005": 3, "T1204": 2, "T1055": 2,
    "T1485": 3, "T1136": 2
}

def get_escalated_events():
    query = {
        "query": {
            "bool": {
                "must": [
                    {"range": {"risk_score": {"gte": ESCALATE_THRESHOLD}}}
                ]
            }
        },
        "sort": [{"@timestamp": {"order": "desc"}}],
        "size": 50
    }
    try:
        resp = requests.post(
            f"{ES_URL}/nexuz-logs-*/_search",
            json=query,
            timeout=10
        )
        return resp.json().get("hits", {}).get("hits", [])
    except Exception as e:
        print(f"[ERROR] ES query failed: {e}")
        return []

def write_case_to_elasticsearch(case_data, case_id, source):
    doc = {
        "timestamp":    datetime.now(timezone.utc).isoformat(),
        "case_id":      case_id,
        "title":        case_data["title"],
        "severity":     case_data["severity"],
        "status":       "New",
        "prediction":   source.get("prediction", "Unknown"),
        "risk_score":   source.get("risk_score", 0),
        "mitre_tag":    source.get("mitre_tag", "Unknown"),
        "src_ip":       source.get("src_ip", "Unknown"),
        "user_id":      source.get("user_id", "Unknown"),
        "source_type":  source.get("source_type", "Unknown"),
        "device":       source.get("device", "Unknown"),
        "action":       "ESCALATE",
        "thehive_url":  f"http://localhost:9000/cases/{case_id}"
    }
    try:
        today = datetime.now().strftime("%Y.%m.%d")
        requests.post(
            f"{ES_URL}/nexuz-cases-{today}/_doc",
            json=doc,
            timeout=10
        )
    except Exception as e:
        print(f"[WARN] Could not write case to ES: {e}")

def create_thehive_case(event):
    source   = event.get("_source", {})
    es_id    = event.get("_id")

    if es_id in PROCESSED_IDS:
        return False

    prediction  = source.get("prediction", "Unknown")
    risk_score  = source.get("risk_score", 0)
    mitre_tag   = source.get("mitre_tag", "Unknown")
    src_ip      = source.get("src_ip", "Unknown")
    user_id     = source.get("user_id", "Unknown")
    source_type = source.get("source_type", "Unknown")
    device      = source.get("device", "Unknown")
    xgb_score   = source.get("xgb_score", 0)
    if_score    = source.get("if_score", 0)
    timestamp   = source.get("@timestamp",
                  datetime.now(timezone.utc).isoformat())

    mitre_code = mitre_tag.split(" ")[0] if mitre_tag else "T1000"
    severity   = MITRE_SEVERITY.get(mitre_code, 2)

    safe_mitre = mitre_tag.replace("—", "-").replace("–", "-") \
                          if mitre_tag else "Unknown"

    case = {
        "title":       f"[NexuzSOC] {prediction} — {source_type} — risk: {risk_score}",
        "description": f"""
## NexuzSOC Automated Alert

**Attack Type:** {prediction}
**MITRE Technique:** {safe_mitre}
**Risk Score:** {risk_score}
**XGBoost Score:** {xgb_score}
**Isolation Forest Score:** {if_score}

## Affected Entity
**User:** {user_id}
**Source IP:** {src_ip}
**Device:** {device}
**Domain:** {source_type}
**Timestamp:** {timestamp}

## Recommended Actions
1. Investigate source IP {src_ip} immediately
2. Check user {user_id} activity in Kibana
3. Review full event timeline in Elasticsearch
4. Block IP if confirmed malicious
        """,
        "severity":     severity,
        "tags":         ["NexuzSOC", "automated", prediction, source_type],
        "tlp":          2,
        "status":       "New",
        "organisation": "NexuzSOC"
    }

    try:
        resp = requests.post(
            f"{THEHIVE_URL}/api/v1/case",
            headers=HEADERS,
            json=case,
            timeout=10
        )
        if resp.status_code in [200, 201]:
            case_id = resp.json().get("_id", "unknown")
            print(f"  ✅ Case created: {case_id} — {prediction} — risk: {risk_score}")
            PROCESSED_IDS.add(es_id)
            write_case_to_elasticsearch(case, case_id, source)
            return True
        else:
            print(f"  ❌ Failed: {resp.status_code} — {resp.text[:100]}")
            return False
    except Exception as e:
        print(f"  ❌ TheHive API error: {e}")
        return False

def main():
    print("=" * 60)
    print("[NEXUZSOC] TheHive Alert Connector started")
    print(f"  Threshold : risk_score >= {ESCALATE_THRESHOLD}")
    print(f"  Polling   : every {POLL_INTERVAL} seconds")
    print(f"  Cases also written to Elasticsearch nexuz-cases-*")
    print("=" * 60)

    while True:
        print(f"\n[{datetime.now().strftime('%H:%M:%S')}] Checking...")
        events     = get_escalated_events()
        new_events = [e for e in events if e.get("_id") not in PROCESSED_IDS]
        print(f"  Found {len(events)} high risk, {len(new_events)} new")

        for event in new_events:
            create_thehive_case(event)

        time.sleep(POLL_INTERVAL)

if __name__ == "__main__":
    main()
