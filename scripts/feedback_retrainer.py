import requests
from datetime import datetime

ES_URL = "http://localhost:9200"

def get_verdicts(verdict_type):
    field = "is_tp" if verdict_type == "TP" else "is_fp"
    query = {
        "query": {"term": {field: True}},
        "size": 1000
    }
    resp = requests.post(
        f"{ES_URL}/nexuz-verdicts-*/_search",
        json=query,
        timeout=10
    )
    return resp.json().get("hits", {}).get("hits", [])

def main():
    print("=" * 60)
    print("[NEXUZSOC] Feedback Retrainer — Model Accuracy Report")
    print(f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 60)

    tp_cases = get_verdicts("TP")
    fp_cases = get_verdicts("FP")
    total    = len(tp_cases) + len(fp_cases)

    if total == 0:
        print("\n  No analyst verdicts found yet.")
        print("  Close some cases in TheHive first.")
        return

    accuracy = (len(tp_cases) / total) * 100
    fp_rate  = (len(fp_cases) / total) * 100

    print(f"\n  Total verdicts    : {total}")
    print(f"  True Positives    : {len(tp_cases)} "
          f"({accuracy:.1f}%) — real attacks")
    print(f"  False Positives   : {len(fp_cases)} "
          f"({fp_rate:.1f}%) — false alarms")

    print(f"\n  Model accuracy    : {accuracy:.1f}%")

    if accuracy >= 90:
        print("  Assessment        : EXCELLENT — model performing well")
    elif accuracy >= 75:
        print("  Assessment        : GOOD — minor tuning needed")
    elif accuracy >= 60:
        print("  Assessment        : FAIR — retraining recommended")
    else:
        print("  Assessment        : POOR — urgent retraining needed")

    print("\n  False positive patterns to fix:")
    for case in fp_cases[:5]:
        src = case.get("_source", {})
        print(f"    → {src.get('title', '')[:60]}")
        print(f"      Summary: {src.get('summary', 'No summary')[:60]}")

    print("\n  True positive patterns (model working correctly):")
    for case in tp_cases[:5]:
        src = case.get("_source", {})
        print(f"    ✅ {src.get('title', '')[:60]}")

if __name__ == "__main__":
    main()
