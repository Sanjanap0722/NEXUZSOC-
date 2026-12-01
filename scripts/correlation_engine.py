import requests
import json
import time
import os
from datetime import datetime, timezone, timedelta
from collections import defaultdict

ES_URL        = "http://localhost:9200"
THEHIVE_URL   = "http://localhost:9000"
API_KEY       = os.environ.get("THEHIVE_API_KEY", "")
POLL_INTERVAL = 30
SESSION_WINDOW = 60
MIN_RISK_SCORE = 0.75
PROCESSED_SESSIONS = set()

HEADERS = {
    "Authorization": f"Bearer {API_KEY}",
    "Content-Type": "application/json"
}

KILL_CHAIN_STAGES = {
    "T1595": "Reconnaissance",
    "T1046": "Reconnaissance",
    "T1110": "Initial Access",
    "T1078": "Initial Access",
    "T1190": "Initial Access",
    "T1068": "Privilege Escalation",
    "T1543": "Persistence",
    "T1053": "Persistence",
    "T1021": "Lateral Movement",
    "T1210": "Lateral Movement",
    "T1048": "Exfiltration",
    "T1041": "Exfiltration",
    "T1485": "Impact",
    "T1498": "Impact",
    "T1499": "Impact",
    "T1203": "Execution",
    "T1055": "Execution",
    "T1059": "Execution",
    "T1071": "Command and Control",
    "T1543": "Command and Control",
}

SEVERITY_MAP = {
    1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"
}

def get_recent_events():
    since = (datetime.now(timezone.utc) - timedelta(minutes=SESSION_WINDOW)).isoformat()
    query = {
        "query": {
            "bool": {
                "must": [
                    {"range": {"risk_score": {"gte": MIN_RISK_SCORE}}},
                    {"range": {"@timestamp": {"gte": since}}}
                ]
            }
        },
        "sort": [{"@timestamp": {"order": "asc"}}],
        "size": 500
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

def group_by_session(events):
    sessions = defaultdict(list)
    for event in events:
        src = event.get("_source", {})
        src_ip  = src.get("src_ip", "unknown")
        user_id = src.get("user_id", "unknown")
        key     = f"{src_ip}:{user_id}"
        sessions[key].append(src)
    return sessions

def analyze_session(session_key, events):
    if len(events) < 2:
        return None

    session_id = f"{session_key}:{events[0].get('@timestamp', '')}"
    if session_id in PROCESSED_SESSIONS:
        return None

    src_ip      = events[0].get("src_ip", "unknown")
    user_id     = events[0].get("user_id", "unknown")
    risk_scores = [e.get("risk_score", 0) for e in events]
    max_risk    = max(risk_scores)
    avg_risk    = sum(risk_scores) / len(risk_scores)
    predictions = list(set([e.get("prediction", "Unknown") for e in events]))
    source_types= list(set([e.get("source_type", "unknown") for e in events]))
    devices     = list(set([e.get("device", "unknown") for e in events]))

    mitre_tags  = []
    for e in events:
        tag = e.get("mitre_tag", "")
        if tag and tag != "None":
            code = tag.split(" ")[0]
            mitre_tags.append(code)
    mitre_tags = list(set(mitre_tags))

    stages_seen = set()
    for tag in mitre_tags:
        stage = KILL_CHAIN_STAGES.get(tag)
        if stage:
            stages_seen.add(stage)

    is_campaign = len(stages_seen) >= 2 or len(events) >= 5

    if not is_campaign:
        return None

    if max_risk >= 0.9:
        severity = 3
    elif max_risk >= 0.8:
        severity = 2
    else:
        severity = 1

    timeline = ""
    for i, e in enumerate(events[:10]):
        ts   = e.get("@timestamp", "unknown")[:19]
        pred = e.get("prediction", "unknown")
        rs   = e.get("risk_score", 0)
        dom  = e.get("source_type", "unknown")
        timeline += f"\n{i+1}. [{ts}] {pred} ({dom}) — risk: {rs}"

    if len(events) > 10:
        timeline += f"\n... and {len(events) - 10} more events"

    case = {
        "title": f"[NexuzSOC] Attack Campaign — {src_ip} — {len(events)} events",
        "description": f"""
## NexuzSOC Correlated Attack Campaign

**Attacker IP:** {src_ip}
**User:** {user_id}
**Total Events:** {len(events)}
**Max Risk Score:** {max_risk}
**Avg Risk Score:** {round(avg_risk, 4)}
**Attack Types:** {', '.join(predictions)}
**Domains Affected:** {', '.join(source_types)}
**Devices:** {', '.join(devices)}

## Kill Chain Stages Detected
{', '.join(stages_seen) if stages_seen else 'Single stage attack'}

## MITRE ATT&CK Techniques
{', '.join(mitre_tags) if mitre_tags else 'Unknown'}

## Event Timeline
{timeline}

## Recommended Actions
1. Block IP {src_ip} at firewall immediately
2. Investigate user {user_id} account
3. Check all affected devices: {', '.join(devices)}
4. Review full timeline in Kibana
        """,
        "severity":     severity,
        "tags":         ["NexuzSOC", "correlated", "campaign", src_ip] + predictions[:3],
        "tlp":          2,
        "status":       "New",
        "organisation": "NexuzSOC"
    }

    return case, session_id

def write_to_elasticsearch(case_data, case_id, session_key, session_events):
    src_ip     = session_events[0].get("src_ip", "unknown")
    prediction = list(set([e.get("prediction", "Unknown")
                           for e in session_events]))[0]
    risk_score = max([e.get("risk_score", 0) for e in session_events])
    mitre_tag  = session_events[0].get("mitre_tag", "Unknown")
    user_id    = session_events[0].get("user_id", "unknown")
    source_type= session_events[0].get("source_type", "unknown")
    device     = session_events[0].get("device", "unknown")

    doc = {
        "timestamp":   datetime.now(timezone.utc).isoformat(),
        "case_id":     case_id,
        "title":       case_data["title"],
        "severity":    case_data["severity"],
        "status":      "New",
        "prediction":  prediction,
        "risk_score":  risk_score,
        "mitre_tag":   mitre_tag,
        "src_ip":      src_ip,
        "user_id":     user_id,
        "source_type": source_type,
        "device":      device,
        "action":      "ESCALATE",
        "event_count": len(session_events),
        "thehive_url": f"http://localhost:9000/cases/{case_id}",
        "tags":        ["correlated", "campaign"]
    }

    try:
        today = datetime.now().strftime("%Y.%m.%d")
        resp  = requests.post(
            f"{ES_URL}/nexuz-cases-{today}/_doc",
            json=doc,
            timeout=10
        )
        if resp.status_code in [200, 201]:
            print(f"  📝 Written to nexuz-cases-{today}")
        else:
            print(f"  ⚠️  ES write failed: {resp.status_code}")
    except Exception as e:
        print(f"  ⚠️  ES write error: {e}")


def create_thehive_case(case_data, session_key=None, session_events=None):
    try:
        resp = requests.post(
            f"{THEHIVE_URL}/api/v1/case",
            headers=HEADERS,
            json=case_data,
            timeout=10
        )
        if resp.status_code in [200, 201]:
            case_id = resp.json().get("_id", "unknown")
            print(f"  ✅ TheHive case: {case_id}")
            # ← Write to Elasticsearch so Kibana can see it
            if session_key and session_events:
                write_to_elasticsearch(
                    case_data, case_id,
                    session_key, session_events
                )
            return case_id
        else:
            print(f"  ❌ Failed: {resp.status_code} — {resp.text[:100]}")
            return None
    except Exception as e:
        print(f"  ❌ Error: {e}")
        return None
def main():
    print("=" * 60)
    print("[NEXUZSOC] Correlation Engine started")
    print(f"  Session window : {SESSION_WINDOW} minutes")
    print(f"  Min risk score : {MIN_RISK_SCORE}")
    print(f"  Poll interval  : {POLL_INTERVAL} seconds")
    print("=" * 60)

    while True:
        print(f"\n[{datetime.now().strftime('%H:%M:%S')}] Analyzing events...")
        events   = get_recent_events()
        print(f"  High risk events in last {SESSION_WINDOW} min: {len(events)}")

        if events:
            sessions = group_by_session(events)
            print(f"  Unique sessions (IP:User): {len(sessions)}")

            for session_key, session_events in sessions.items():
                result = analyze_session(session_key, session_events)
                if result:
                    case_data, session_id = result
                    print(f"\n  🔗 Campaign detected: {session_key}")
                    print(f"     Events     : {len(session_events)}")
                    print(f"     Attack types: {list(set([e.get('prediction') for e in session_events]))}")

                    case_id = create_thehive_case(case_data, session_key, session_events)
                    if case_id:
                        print(f"  ✅ Correlated case created: {case_id}")
                        PROCESSED_SESSIONS.add(session_id)

        time.sleep(POLL_INTERVAL)

if __name__ == "__main__":
    main()
