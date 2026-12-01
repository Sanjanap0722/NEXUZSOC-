import requests
import json
import time
import os
from datetime import datetime, timezone

THEHIVE_URL = "http://localhost:9000"
ES_URL      = "http://localhost:9200"
API_KEY     = os.environ.get("THEHIVE_API_KEY", "")
HEADERS     = {
    "Authorization": f"Bearer {API_KEY}",
    "Content-Type": "application/json"
}

PROCESSED_FILE = "/home/samiksha_r/NexuzSOC/logs/processed_verdicts.json"

def load_processed():
    try:
        if os.path.exists(PROCESSED_FILE):
            with open(PROCESSED_FILE, "r") as f:
                return set(json.load(f))
    except:
        pass
    return set()

def save_processed(ids):
    try:
        with open(PROCESSED_FILE, "w") as f:
            json.dump(list(ids), f)
    except:
        pass

def get_resolved_cases():
    """
    Why: We only want cases the analyst has closed.
    Open cases have no verdict yet.
    Resolved cases have TP or FP decision.
    """
    try:
        resp = requests.post(
            f"{THEHIVE_URL}/api/v1/case/_search?max=200",
            headers=HEADERS,
            json={
                "query": [
                    {"_name": "listCase"},
                    {
                        "_name": "filter",
                        "_field": "status",
                        "_value": "Resolved"
                    }
                ]
            },
            timeout=10
        )
        if resp.status_code == 200:
            data = resp.json()
            return data if isinstance(data, list) else data.get("data", [])
    except Exception as e:
        print(f"[ERROR] TheHive query failed: {e}")
    return []

def write_verdict_to_es(case, verdict):
    """
    Why: We write the verdict to Elasticsearch so Kibana
    can display TP/FP ratio in the dashboard.
    Without this Kibana cannot see analyst decisions.
    """
    doc = {
        "timestamp":   datetime.now(timezone.utc).isoformat(),
        "case_id":     case.get("_id"),
        "case_number": case.get("number"),
        "title":       case.get("title", "")[:80],
        "verdict":     verdict,
        "is_tp":       verdict == "TruePositive",
        "is_fp":       verdict == "FalsePositive",
        "closed_by":   case.get("assignee", "unknown"),
        "summary":     case.get("summary", "No summary provided"),
        "tags":        case.get("tags", []),
        "severity":    case.get("severity", 2)
    }

    try:
        today = datetime.now().strftime("%Y.%m.%d")
        resp  = requests.post(
            f"{ES_URL}/nexuz-verdicts-{today}/_doc",
            json=doc,
            timeout=10
        )
        return resp.status_code in [200, 201]
    except Exception as e:
        print(f"[ERROR] ES write failed: {e}")
        return False

def main():
    print("=" * 60)
    print("[NEXUZSOC] Verdict Tracker started")
    print("  Monitors TheHive for analyst TP/FP decisions")
    print("  Writes verdicts to nexuz-verdicts-* index")
    print("  Poll interval: every 30 seconds")
    print("=" * 60)

    processed = load_processed()

    while True:
        print(f"\n[{datetime.now().strftime('%H:%M:%S')}] "
              f"Checking for analyst verdicts...")

        cases   = get_resolved_cases()
        new_found = 0

        for case in cases:
            case_id = case.get("_id")
            verdict = case.get("resolutionStatus", "")

            # Skip already processed or cases with no verdict
            if case_id in processed or not verdict:
                continue

            new_found += 1
            number = case.get("number", "?")
            title  = case.get("title", "")[:50]

            print(f"\n  📋 New verdict — Case #{number}")
            print(f"     Title  : {title}")
            print(f"     Verdict: {verdict}")

            if write_verdict_to_es(case, verdict):
                processed.add(case_id)
                save_processed(processed)

                if verdict == "TruePositive":
                    print(f"  🔴 TRUE POSITIVE — real attack confirmed")
                    print(f"     Model was CORRECT ✅")
                elif verdict == "FalsePositive":
                    print(f"  🟢 FALSE POSITIVE — not a real attack")
                    print(f"     Model needs TUNING ⚠️")
                else:
                    print(f"  🟡 INDETERMINATE — analyst unsure")

        if new_found == 0:
            print(f"  No new verdicts found "
                  f"({len(processed)} total processed)")

        time.sleep(30)

if __name__ == "__main__":
    main()
