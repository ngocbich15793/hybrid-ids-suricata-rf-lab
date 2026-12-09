# hybrid-ids-suricata-rf-lab

Runtime pipeline and lab experiments for **A Hybrid Two-Stage Network IDS Using Suricata and Random Forests** (*Journal of Informatics and Web Engineering*, 2026).

> **Scope:** this repository documents the runtime pipeline and the live lab experiments. Trained model files, datasets and training code are not included. Data-processing code is in [A-Hybrid-Two-Stage-Network-IDS](https://github.com/ngocbich15793/A-Hybrid-Two-Stage-Network-IDS).

## Overview

The system combines signature-based detection (Suricata, 24 rules) with a two-stage Random Forest classifier on CICFlowMeter flow features. Stage 1 is a binary attack/benign gate. Stage 2 classifies flows flagged as attacks into 14 attack types. Suricata alerts and ML predictions are correlated and shown on a dashboard.

## Pipeline

```text
PCAP
├─► Branch A: Suricata (24 rules) ─► alerts
└─► Branch B: CICFlowMeter ─► preprocessing ─► Stage 1 (binary) ─► Stage 2 (multiclass) ─► predictions

alerts + predictions ─► alert aggregation ─► dashboard
```

An automated script runs the full cycle in about 90 seconds per capture.

## Repository contents

| File | Purpose |
|---|---|
| `runtime/generate_pcap.py` | Generates synthetic attack and benign PCAPs for pipeline testing |
| `runtime/run_cicflow.py` | Runs CICFlowMeter on PCAP files |
| `runtime/alert_aggregator.py` | Merges Suricata alerts with ML predictions |
| `runtime/dashboard_server.py` | Serves the real-time dashboard |
| `runtime/auto_pipeline.sh` | Orchestrates the full pipeline |

## Results (from the paper)

- Stage 1 (binary): 99.49% macro F1 and 0.52% missed-attack rate on the CIC-IDS2017 test set.
- Stage 2 (multiclass): 0.9023 macro F1 for a 15-class model (14 attack types + BENIGN) on the full CIC-IDS2017 test set.
- The two stages were evaluated separately, not end-to-end.

## Live lab experiment

Three attack scenarios were run in a VMware and Docker lab (Kali Linux tools against OWASP Juice Shop). Traffic was captured with `tcpdump` on the loopback interface (`lo`, filter `tcp port 8080`), converted to flows with CICFlowMeter, and classified by the multiclass model.

| Scenario | Setup | Flows | Multiclass result |
|---|---|---|---|
| Web brute force (Hydra) | 500 passwords, 16 threads, about 2 minutes, login endpoint | 2,296 | 100% BENIGN (mean proba_BENIGN 99.46%) |
| XSS scan (OWASP ZAP) | Automated Scan against `localhost:8080`, stopped at about 20% | 81 | 100% BENIGN (mean proba_BENIGN 75.10%; max non-BENIGN 38% toward Heartbleed) |
| SYN flood (hping3) | `--flood`, port 8080, under 30 seconds | 6 | 100% BENIGN (mean proba_BENIGN 98.67%) |

Only the multiclass model was applied to these captures; it classified all three as BENIGN. The binary gate (Stage 1) was not run on them.

Likely causes:

- **Distribution shift:** the lab traffic was captured on a loopback interface through Docker, while the training data (CIC-IDS2017) comes from Ethernet captures across multiple machines. Timing (inter-arrival time, flow duration) and packet-size distributions are likely to differ.
- **Payload-blind features:** HTTP brute force and XSS have flow statistics that are close to normal HTTP traffic, and the model is also weak on these classes on the benchmark test set.
- **Too few flows for DoS:** the hping3 capture produced only 6 flows, which is not enough to draw conclusions about DoS detection.

The ZAP session had lower BENIGN probability than the other two, which suggests the model saw some anomaly but did not map it to the XSS class. Suricata rules are intended to complement the flow-based model for payload-level attacks; they were not evaluated on these captures.

## Limitations

- The models are trained on public datasets and lab traffic differs from them. The multiclass model classified all three lab captures as BENIGN, and the binary gate was not run on them.
- Stage 1 uses a lowered threshold (0.2) to miss fewer attacks; the cost is more benign flows being flagged (false positives).
- Stage 2 labels a flow `ATTACK_UNCERTAIN` when its top attack probability is below 0.005, a floor chosen empirically so that rare classes (e.g. SQL Injection with 17 training samples, Infiltration with 29) are not all pushed to uncertain. Per-class results for these classes rest on very few test samples (4 SQL Injection, 7 Infiltration).
- The dashboard demo runs on synthetic PCAPs (`generate_pcap.py`), so its BENIGN share (73-75%) reflects that fixed traffic mix, not natural traffic.
- This repository is not self-contained: the scripts expect model files and `AI/prepare_lab_csv.py` outside the repo. Set `MODEL_DIR`, `BINARY_MODEL` and `BINARY_LE` as environment variables.
- The paper reports 30 Suricata rules; the rules file currently loaded by the pipeline contains 24.