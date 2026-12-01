from kafka import KafkaProducer
import json
import time
import urllib.request
import datetime

producer = KafkaProducer(
    bootstrap_servers=['localhost:9093'],
    value_serializer=lambda v: json.dumps(v).encode('utf-8')
)

timestamp = datetime.datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%SZ')

event = {
    "timestamp": timestamp,
    "user_id": "test_user_pipeline",
    "src_ip": "45.33.32.156",
    "source_type": "server",
    "asset_type": "web_server",
    "activity": "Authentication Failed",
    "status": "Failure",
    "device": "server1",
    "duration": 5,
    "bytes_in": 1000,
    "bytes_out": 500,
    "packets_in": 20,
    "packets_out": 15,
    "dst_port": 22,
    "failed_attempts": 150,
    "sudo_commands": 0,
    "process_id": 5678,
    "hour_of_day": 3,
    "unique_ips": 1,
    "service_restarts": 0,
    "new_accounts": 0,
    "cron_modified": 0
}

print("[1] Sending test event to Kafka topic-server-logs...")
producer.send('topic-server-logs', value=event)
producer.flush()
print(f"[2] Event sent with user_id: test_user_pipeline")
print("[3] Waiting 15 seconds for pipeline to process...")
time.sleep(15)

print("[4] Checking Elasticsearch for scored event...")
url = 'http://localhost:9200/nexuz-logs-*/_search?q=user_id:test_user_pipeline&size=1'
req = urllib.request.urlopen(url)
data = json.loads(req.read())
hits = data['hits']['total']['value']
print(f"[5] Events found: {hits}")

if hits > 0:
    source = data['hits']['hits'][0]['_source']
    print(f"\n── Event in Elasticsearch ──────────────")
    print(f"  user_id     : {source.get('user_id', 'N/A')}")
    print(f"  src_ip      : {source.get('src_ip', 'N/A')}")
    print(f"  source_type : {source.get('source_type', 'N/A')}")
    print(f"  prediction  : {source.get('prediction', 'NOT SCORED')}")
    print(f"  risk_score  : {source.get('risk_score', 'NOT SCORED')}")
    print(f"  xgb_score   : {source.get('xgb_score', 'NOT SCORED')}")
    print(f"  if_score    : {source.get('if_score', 'NOT SCORED')}")
    print(f"  mitre_tag   : {source.get('mitre_tag', 'NOT SCORED')}")
    print(f"  action      : {source.get('action', 'NOT SCORED')}")
    print(f"  escalate    : {source.get('escalate', 'NOT SCORED')}")

    if source.get('prediction'):
        print(f"\n✅ PIPELINE WORKING END TO END")
        print(f"   Kafka → Logstash → Scoring Engine → Elasticsearch")
    else:
        print(f"\n⚠️  Event reached Elasticsearch but not scored yet")
        print(f"   Wait a few more seconds and check Logstash logs")
else:
    print("  No events found — check Logstash logs")

print("\n[NEXUZSOC] Pipeline test complete!")
