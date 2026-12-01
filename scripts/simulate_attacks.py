from kafka import KafkaProducer
import json, datetime, random, time

producer = KafkaProducer(
    bootstrap_servers='localhost:9093',
    value_serializer=lambda v: json.dumps(v).encode('utf-8')
)

def ts():
    return datetime.datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%SZ')

# ── SERVER LOGS ───────────────────────────────────────────────────────────────
server_events = [
    # SSH Brute Force — high volume attacker
    {"asset_type": "domain_controller", "threat_intel": "abuseipdb",
     "failed_attempts": 200, "src_ip": "45.33.32.156", "user_id": "admin",
     "device": "dc01", "dst_port": 22, "activity": "SSH Brute Force",
     "bytes_in": 5000, "bytes_out": 200, "packets_in": 200, "packets_out": 50,
     "duration": 5, "sudo_commands": 0, "service_restarts": 0,
     "new_accounts": 0, "cron_modified": 0, "unique_ips": 1},

    # Privilege Escalation via sudo
    {"asset_type": "domain_controller", "threat_intel": "abuseipdb",
     "failed_attempts": 2, "src_ip": "192.168.1.50", "user_id": "jdoe",
     "device": "dc01", "dst_port": 22, "activity": "Privilege Escalation",
     "bytes_in": 1000, "bytes_out": 500, "packets_in": 30, "packets_out": 20,
     "duration": 60, "sudo_commands": 50, "service_restarts": 3,
     "new_accounts": 1, "cron_modified": 1, "unique_ips": 1},

    # Web Shell upload
    {"asset_type": "web_server", "threat_intel": "abuseipdb",
     "failed_attempts": 0, "src_ip": "203.0.113.42", "user_id": "www-data",
     "device": "webserver01", "dst_port": 80, "activity": "Web Shell Upload",
     "bytes_in": 15000, "bytes_out": 20000, "packets_in": 100, "packets_out": 120,
     "duration": 120, "sudo_commands": 30, "service_restarts": 2,
     "new_accounts": 0, "cron_modified": 2, "unique_ips": 1},

    # SSH Brute Force from different IP
    {"asset_type": "web_server", "threat_intel": "abuseipdb",
     "failed_attempts": 150, "src_ip": "185.220.101.45", "user_id": "root",
     "device": "webserver02", "dst_port": 22, "activity": "SSH Brute Force",
     "bytes_in": 3000, "bytes_out": 100, "packets_in": 150, "packets_out": 30,
     "duration": 3, "sudo_commands": 0, "service_restarts": 0,
     "new_accounts": 0, "cron_modified": 0, "unique_ips": 1},

    # Cron persistence
    {"asset_type": "web_server", "threat_intel": "new_domain",
     "failed_attempts": 0, "src_ip": "10.0.1.15", "user_id": "deploy",
     "device": "appserver01", "dst_port": 22, "activity": "Cron Modification",
     "bytes_in": 500, "bytes_out": 200, "packets_in": 10, "packets_out": 5,
     "duration": 30, "sudo_commands": 5, "service_restarts": 1,
     "new_accounts": 0, "cron_modified": 3, "unique_ips": 1},

    # Normal admin activity
    {"asset_type": "web_server", "threat_intel": "none",
     "failed_attempts": 0, "src_ip": "10.0.0.1", "user_id": "sysadmin",
     "device": "server01", "dst_port": 22, "activity": "Normal Login",
     "bytes_in": 2000, "bytes_out": 1000, "packets_in": 20, "packets_out": 15,
     "duration": 300, "sudo_commands": 2, "service_restarts": 0,
     "new_accounts": 0, "cron_modified": 0, "unique_ips": 1},

    # DoS attack
    {"asset_type": "web_server", "threat_intel": "abuseipdb",
     "failed_attempts": 0, "src_ip": "91.108.4.1", "user_id": "unknown",
     "device": "webserver01", "dst_port": 80, "activity": "DoS Attack",
     "bytes_in": 999999, "bytes_out": 100, "packets_in": 10000, "packets_out": 50,
     "duration": 1, "sudo_commands": 0, "service_restarts": 5,
     "new_accounts": 0, "cron_modified": 0, "unique_ips": 500},

    # New backdoor account
    {"asset_type": "domain_controller", "threat_intel": "abuseipdb",
     "failed_attempts": 0, "src_ip": "10.0.1.99", "user_id": "hacker",
     "device": "dc01", "dst_port": 22, "activity": "Backdoor Account",
     "bytes_in": 500, "bytes_out": 300, "packets_in": 15, "packets_out": 10,
     "duration": 45, "sudo_commands": 20, "service_restarts": 0,
     "new_accounts": 3, "cron_modified": 0, "unique_ips": 1},
]

# ── NETWORK LOGS ──────────────────────────────────────────────────────────────
network_events = [
    # DDoS attack
    {"asset_type": "app_server", "threat_intel": "abuseipdb",
     "src_ip": "10.0.0.99", "user_id": "unknown", "device": "appserver1",
     "dst_port": 80, "protocol": 6, "bytes_in": 999999, "bytes_out": 999999,
     "packets_in": 50000, "packets_out": 50000, "syn_flag": 1, "ack_flag": 0,
     "psh_flag": 0, "duration": 0.001, "flow_iat_mean": 0.0001,
     "pkt_rate": 50000, "byte_rate": 999999},

    # Port scan
    {"asset_type": "web_server", "threat_intel": "abuseipdb",
     "src_ip": "172.16.0.5", "user_id": "unknown", "device": "firewall1",
     "dst_port": 445, "protocol": 6, "bytes_in": 100, "bytes_out": 0,
     "packets_in": 1, "packets_out": 0, "syn_flag": 1, "ack_flag": 0,
     "psh_flag": 0, "duration": 0.0001, "flow_iat_mean": 0.001,
     "pkt_rate": 1000, "byte_rate": 100},

    # C2 beaconing
    {"asset_type": "web_server", "threat_intel": "abuseipdb",
     "src_ip": "198.51.100.1", "user_id": "unknown", "device": "infected-pc",
     "dst_port": 443, "protocol": 6, "bytes_in": 200, "bytes_out": 150,
     "packets_in": 5, "packets_out": 4, "syn_flag": 1, "ack_flag": 1,
     "psh_flag": 1, "duration": 0.5, "flow_iat_mean": 60.0,
     "pkt_rate": 10, "byte_rate": 350},

    # Lateral movement
    {"asset_type": "web_server", "threat_intel": "none",
     "src_ip": "10.0.1.50", "user_id": "service_acc", "device": "internal-srv",
     "dst_port": 3389, "protocol": 6, "bytes_in": 5000, "bytes_out": 8000,
     "packets_in": 50, "packets_out": 80, "syn_flag": 1, "ack_flag": 1,
     "psh_flag": 0, "duration": 120, "flow_iat_mean": 2.4,
     "pkt_rate": 1.1, "byte_rate": 108},

    # DNS tunneling
    {"asset_type": "web_server", "threat_intel": "new_domain",
     "src_ip": "10.0.0.25", "user_id": "unknown", "device": "workstation05",
     "dst_port": 53, "protocol": 17, "bytes_in": 8000, "bytes_out": 6000,
     "packets_in": 200, "packets_out": 180, "syn_flag": 0, "ack_flag": 0,
     "psh_flag": 0, "duration": 300, "flow_iat_mean": 1.5,
     "pkt_rate": 0.67, "byte_rate": 46},

    # Normal web traffic
    {"asset_type": "web_server", "threat_intel": "none",
     "src_ip": "10.0.0.5", "user_id": "user01", "device": "workstation01",
     "dst_port": 443, "protocol": 6, "bytes_in": 50000, "bytes_out": 5000,
     "packets_in": 60, "packets_out": 40, "syn_flag": 1, "ack_flag": 1,
     "psh_flag": 1, "duration": 30, "flow_iat_mean": 0.5,
     "pkt_rate": 3.3, "byte_rate": 1833},

    # FTP brute force
    {"asset_type": "web_server", "threat_intel": "abuseipdb",
     "src_ip": "45.33.32.100", "user_id": "anonymous", "device": "ftpserver",
     "dst_port": 21, "protocol": 6, "bytes_in": 2000, "bytes_out": 500,
     "packets_in": 100, "packets_out": 80, "syn_flag": 1, "ack_flag": 0,
     "psh_flag": 0, "duration": 10, "flow_iat_mean": 0.1,
     "pkt_rate": 18, "byte_rate": 250},

    # Exploit attempt
    {"asset_type": "app_server", "threat_intel": "abuseipdb",
     "src_ip": "203.0.113.99", "user_id": "unknown", "device": "appserver2",
     "dst_port": 8080, "protocol": 6, "bytes_in": 15000, "bytes_out": 200,
     "packets_in": 30, "packets_out": 5, "syn_flag": 1, "ack_flag": 1,
     "psh_flag": 1, "duration": 0.5, "flow_iat_mean": 0.016,
     "pkt_rate": 70, "byte_rate": 30400},
]

# ── DATABASE LOGS ─────────────────────────────────────────────────────────────
database_events = [
    # SQL Injection
    {"asset_type": "database_server", "threat_intel": "abuseipdb",
     "src_ip": "10.0.0.5", "user_id": "db_user", "device": "dbserver1",
     "query_type": 1, "rows_returned": 50000, "rows_exported": 50000,
     "failed_logins": 0, "query_length": 500, "distinct_tables": 10,
     "query_volume_30m": 1000, "bytes_transferred": 999999,
     "is_admin_command": 0, "special_chars": 5, "has_union": 1,
     "has_or_true": 1, "has_sleep": 1, "has_drop": 0,
     "has_information_schema": 1, "is_off_hours": 1, "hour_of_day": 2},

    # Bulk data export
    {"asset_type": "database_server", "threat_intel": "abuseipdb",
     "src_ip": "10.0.0.6", "user_id": "analyst", "device": "dbserver1",
     "query_type": 1, "rows_returned": 100000, "rows_exported": 100000,
     "failed_logins": 0, "query_length": 200, "distinct_tables": 5,
     "query_volume_30m": 500, "bytes_transferred": 5000000,
     "is_admin_command": 0, "special_chars": 0, "has_union": 0,
     "has_or_true": 0, "has_sleep": 0, "has_drop": 0,
     "has_information_schema": 0, "is_off_hours": 1, "hour_of_day": 3},

    # Schema destruction
    {"asset_type": "database_server", "threat_intel": "abuseipdb",
     "src_ip": "10.0.1.10", "user_id": "temp_user", "device": "dbserver2",
     "query_type": 3, "rows_returned": 0, "rows_exported": 0,
     "failed_logins": 0, "query_length": 100, "distinct_tables": 8,
     "query_volume_30m": 50, "bytes_transferred": 1000,
     "is_admin_command": 1, "special_chars": 2, "has_union": 0,
     "has_or_true": 0, "has_sleep": 0, "has_drop": 1,
     "has_information_schema": 0, "is_off_hours": 1, "hour_of_day": 1},

    # Off hours access
    {"asset_type": "database_server", "threat_intel": "none",
     "src_ip": "10.0.0.200", "user_id": "finance_user", "device": "dbserver1",
     "query_type": 1, "rows_returned": 500, "rows_exported": 500,
     "failed_logins": 0, "query_length": 50, "distinct_tables": 2,
     "query_volume_30m": 20, "bytes_transferred": 50000,
     "is_admin_command": 0, "special_chars": 0, "has_union": 0,
     "has_or_true": 0, "has_sleep": 0, "has_drop": 0,
     "has_information_schema": 0, "is_off_hours": 1, "hour_of_day": 3},

    # DB brute force
    {"asset_type": "database_server", "threat_intel": "abuseipdb",
     "src_ip": "45.33.32.156", "user_id": "sa", "device": "dbserver1",
     "query_type": 0, "rows_returned": 0, "rows_exported": 0,
     "failed_logins": 100, "query_length": 20, "distinct_tables": 0,
     "query_volume_30m": 0, "bytes_transferred": 5000,
     "is_admin_command": 0, "special_chars": 0, "has_union": 0,
     "has_or_true": 0, "has_sleep": 0, "has_drop": 0,
     "has_information_schema": 0, "is_off_hours": 1, "hour_of_day": 2},

    # Normal query
    {"asset_type": "database_server", "threat_intel": "none",
     "src_ip": "10.0.0.10", "user_id": "app_service", "device": "dbserver1",
     "query_type": 1, "rows_returned": 50, "rows_exported": 0,
     "failed_logins": 0, "query_length": 30, "distinct_tables": 2,
     "query_volume_30m": 100, "bytes_transferred": 5000,
     "is_admin_command": 0, "special_chars": 0, "has_union": 0,
     "has_or_true": 0, "has_sleep": 0, "has_drop": 0,
     "has_information_schema": 0, "is_off_hours": 0, "hour_of_day": 10},
]

# ── ENDPOINT LOGS ─────────────────────────────────────────────────────────────
endpoint_events = [
    # Malware execution with base64 powershell
    {"asset_type": "workstation", "threat_intel": "abuseipdb",
     "src_ip": "10.0.0.12", "user_id": "jdoe", "device": "ws-jdoe",
     "processId": 4444, "parentProcessId": 1, "userId": 1000, "eventId": 11,
     "threadId": 100, "argsNum": 5, "returnValue": 0, "process_freq": 0.001,
     "process_is_rare": 1, "parent_freq": 0.5, "cmd_length": 900,
     "has_base64": 1, "has_powershell": 1, "has_admin_tools": 1,
     "pid_depth": 5, "is_off_hours": 1, "is_night": 1, "hour_of_day": 2},

    # Suspicious process spawning
    {"asset_type": "workstation", "threat_intel": "abuseipdb",
     "src_ip": "10.0.0.15", "user_id": "msmith", "device": "ws-msmith",
     "processId": 5555, "parentProcessId": 2, "userId": 1001, "eventId": 11,
     "threadId": 200, "argsNum": 8, "returnValue": 0, "process_freq": 0.0001,
     "process_is_rare": 1, "parent_freq": 0.1, "cmd_length": 1200,
     "has_base64": 1, "has_powershell": 1, "has_admin_tools": 1,
     "pid_depth": 8, "is_off_hours": 1, "is_night": 1, "hour_of_day": 3},

    # Ransomware precursor
    {"asset_type": "workstation", "threat_intel": "abuseipdb",
     "src_ip": "10.0.0.20", "user_id": "finance01", "device": "ws-finance01",
     "processId": 7777, "parentProcessId": 4, "userId": 1002, "eventId": 59,
     "threadId": 300, "argsNum": 10, "returnValue": 0, "process_freq": 0.0005,
     "process_is_rare": 1, "parent_freq": 0.2, "cmd_length": 1500,
     "has_base64": 1, "has_powershell": 1, "has_admin_tools": 1,
     "pid_depth": 10, "is_off_hours": 0, "is_night": 0, "hour_of_day": 14},

    # Insider threat — data access
    {"asset_type": "workstation", "threat_intel": "none",
     "src_ip": "10.0.0.30", "user_id": "hr_user", "device": "ws-hr01",
     "processId": 8888, "parentProcessId": 3, "userId": 1003, "eventId": 11,
     "threadId": 400, "argsNum": 3, "returnValue": 0, "process_freq": 0.01,
     "process_is_rare": 0, "parent_freq": 0.8, "cmd_length": 200,
     "has_base64": 0, "has_powershell": 0, "has_admin_tools": 1,
     "pid_depth": 3, "is_off_hours": 1, "is_night": 0, "hour_of_day": 22},

    # USB insertion suspicious
    {"asset_type": "workstation", "threat_intel": "none",
     "src_ip": "10.0.0.40", "user_id": "contractor01", "device": "ws-contractor",
     "processId": 9999, "parentProcessId": 1, "userId": 1004, "eventId": 6,
     "threadId": 500, "argsNum": 2, "returnValue": 0, "process_freq": 0.005,
     "process_is_rare": 1, "parent_freq": 0.9, "cmd_length": 50,
     "has_base64": 0, "has_powershell": 0, "has_admin_tools": 0,
     "pid_depth": 2, "is_off_hours": 0, "is_night": 0, "hour_of_day": 16},

    # Normal user activity
    {"asset_type": "workstation", "threat_intel": "none",
     "src_ip": "10.0.0.50", "user_id": "normal_user", "device": "ws-user01",
     "processId": 1111, "parentProcessId": 1, "userId": 1005, "eventId": 1,
     "threadId": 600, "argsNum": 1, "returnValue": 0, "process_freq": 0.9,
     "process_is_rare": 0, "parent_freq": 0.95, "cmd_length": 20,
     "has_base64": 0, "has_powershell": 0, "has_admin_tools": 0,
     "pid_depth": 1, "is_off_hours": 0, "is_night": 0, "hour_of_day": 10},
]

# ── WEIGHTED TOPIC DISTRIBUTION ───────────────────────────────────────────────
# Server logs most common (40%), network (30%), database (20%), endpoint (10%)
weighted_topics = (
    ["topic-server-logs"] * 4 +
    ["topic-network-logs"] * 3 +
    ["topic-database-logs"] * 2 +
    ["topic-endpoint-logs"] * 1
)

topic_events = {
    "topic-server-logs":   server_events,
    "topic-network-logs":  network_events,
    "topic-database-logs": database_events,
    "topic-endpoint-logs": endpoint_events,
}

print("=" * 60)
print("  NexuzSOC Attack Simulation")
print("  Simulating real company server environment")
print("  Server 40% | Network 30% | Database 20% | Endpoint 10%")
print("=" * 60)

count = 0
attack_count = 0
normal_count = 0

while True:
    topic = random.choice(weighted_topics)
    events = topic_events[topic]
    event  = random.choice(events).copy()
    event["timestamp"]   = ts()
    event["source_type"] = topic.replace("topic-", "").replace("-logs", "")

    producer.send(topic, value=event)
    producer.flush()
    count += 1

    domain      = topic.replace("topic-", "").replace("-logs", "")
    activity    = event.get("activity", event.get("query_type", "process"))
    src_ip      = event.get("src_ip", "unknown")
    threat      = event.get("threat_intel", "none")

    if threat == "abuseipdb":
        attack_count += 1
        print(f"[{count}] 🔴 ATTACK  → {domain:10} | {str(activity):30} | {src_ip}")
    elif threat == "new_domain":
        print(f"[{count}] 🟡 SUSPECT → {domain:10} | {str(activity):30} | {src_ip}")
    else:
        normal_count += 1
        print(f"[{count}] 🟢 NORMAL  → {domain:10} | {str(activity):30} | {src_ip}")

    time.sleep(1)
