import requests

THEHIVE_URL = "http://localhost:9000"
API_KEY     = "6XeaWUt9wD40NP8SCNKyLjquccUC4cMj"
HEADERS     = {
    "Authorization": f"Bearer {API_KEY}",
    "Content-Type": "application/json"
}

def get_cases():
    resp = requests.post(
        f"{THEHIVE_URL}/api/v1/case/_search?max=2000",
        headers=HEADERS,
        json={
            "query": [
                {"_name": "listCase"}
            ]
        }
    )
    print(f"  API status: {resp.status_code}")
    data = resp.json()
    if isinstance(data, list):
        return data
    return data.get("data", [])

def delete_case(case_id):
    resp = requests.delete(
        f"{THEHIVE_URL}/api/v1/case/{case_id}/force",
        headers=HEADERS
    )
    return resp.status_code in [200, 204]

print("Fetching all cases...")
cases   = get_cases()
print(f"  Total cases found: {len(cases)}")
deleted = 0
kept    = 0

for case in cases:
    tags    = case.get("tags", [])
    case_id = case.get("_id")
    title   = case.get("title", "")[:60]

    if "correlated" in tags:
        kept += 1
        print(f"  KEEP → {title}")
    else:
        if delete_case(case_id):
            deleted += 1
            print(f"  DEL  → {title}")
        else:
            print(f"  FAIL → could not delete {case_id}")

print(f"\n✅ Kept    : {kept} correlated cases")
print(f"🗑  Deleted : {deleted} duplicate cases")
