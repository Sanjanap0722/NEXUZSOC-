# NexuzSOC - Security Operations Center

## Overview
NexuzSOC is a real-time threat detection and response platform built using industry-standard open source tools. 

## Architecture
Wazuh + Filebeat -> Kafka -> Logstash -> Elasticsearch -> Kibana
                                       |
                              ML Scoring Engine
                              XGBoost + Isolation Forest
                                       |
                              Correlation Engine
                                       |
                                TheHive Cases

## Prerequisites
* Docker and Docker Compose
* Python 3.8+
* 8GB RAM minimum
* 50GB disk space

## Installation

Step 1 - Clone the project
cd NexuzSOC

Step 2 - Configure environment
cp .env.example .env
nano .env

Step 3 - Start all services
docker-compose up -d

Step 4 - Verify all containers running
docker ps

## Services
Kibana         : http://localhost:5601  (elastic/changeme)
TheHive        : http://localhost:9000  (admin@thehive.local/secret)
Elasticsearch  : http://localhost:9200  (elastic/changeme)
Scoring Engine : http://localhost:8000  (no auth required)

## Import Kibana Dashboard
1. Open http://localhost:5601
2. Go to Stack Management -> Saved Objects
3. Click Import
4. Upload kibana_dashboard.ndjson
5. Click Import

## Running the Simulation
Terminal 1 - Start simulation:
python3 scripts/simulate_attacks.py

Terminal 2 - Start correlation engine:
THEHIVE_API_KEY=your_key python3 scripts/correlation_engine.py

## Script Descriptions
simulate_attacks.py                : Generates fake attack events
correlation_engine.py              : Groups events into campaigns
thehive_connector.py               : Creates individual TheHive cases
pipeline_monitor.py                : Monitors pipeline health
feedback_retrainer.py              : Retrains ML models from verdicts
verdict_tracker.py                 : Tracks analyst verdicts
cleanup_cases.py                   : Cleans duplicate cases
generate_server_logs.py            : Generates synthetic server logs
generate_application_logs.py       : Generates synthetic application logs
train_server_xgboost.py            : Trains server XGBoost model
train_server_isolation_forest.py   : Trains server Isolation Forest model
train_application_xgboost.py       : Trains application XGBoost model
validate_server_model.py           : Validates server ML model
validate_and_test_application.py   : Validates application ML model
process_beth.py                    : Processes BETH dataset
process_loghub.py                  : Processes LogHub dataset
test_pipeline.py                   : Tests full pipeline
test_server_models.py              : Tests server ML models

## ML Models
Server   : XGBoost + Isolation Forest
Network  : XGBoost + Isolation Forest
Endpoint : XGBoost + Isolation Forest
Database : XGBoost + Isolation Forest

## Risk Score Thresholds
ESCALATE : risk_score >= 0.8 (Critical - TheHive case created)
ELEVATED : 0.6<risk_score<0.8  (Warning)
LOG      : 0.4<risk_score <  0.6 (Informational)
DISCARD  : risk_score<0.4 (Discard)

## MITRE ATT&CK Coverage
T1110 - Brute Force
T1190 - Exploit Public Facing Application
T1059 - Command and Scripting Interpreter
T1498 - Network Denial of Service
T1078 - Valid Accounts
T1203 - Exploitation for Client Execution
T1046 - Network Service Scanning
T1595 - Active Scanning
T1068 - Exploitation for Privilege Escalation

## Troubleshooting
No data in Kibana:
curl -s http://localhost:9200/nexuz-logs-*/_count

TheHive not accessible:
docker restart nexuzsoc-thehive-1

Logstash not processing:
docker logs nexuzsoc-logstash-1

Scoring engine not responding:
docker restart nexuzsoc-scoring-engine-1

## Built With
Elasticsearch  : 7.17.10
Kibana         : 7.17.10
Logstash       : 8.11.0
Kafka          : 7.4.0
TheHive        : 5.2
Redis          : 7.0
Cassandra      : 4.1
XGBoost        : Latest
Scikit-learn   : Latest
Python         : 3.8+

