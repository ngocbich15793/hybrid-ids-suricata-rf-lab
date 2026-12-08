# hybrid-ids-suricata-rf-lab

Runtime pipeline and lab experiments for **A Hybrid Two-Stage Network IDS Using Suricata and Random Forests** (*Journal of Informatics and Web Engineering*, 2026).

> **Scope:** this repository documents the runtime pipeline and the live lab experiments. Trained model files, datasets and training code are not included. Data-processing code is in [A-Hybrid-Two-Stage-Network-IDS](https://github.com/ngocbich15793/A-Hybrid-Two-Stage-Network-IDS).

## Overview

The system combines signature-based detection (Suricata, 30 rules) with a two-stage Random Forest classifier on CICFlowMeter flow features. Stage 1 is a binary attack/benign gate. Stage 2 classifies confirmed attacks into 14 attack types. Suricata alerts and ML predictions are correlated and shown on a dashboard.

## Pipeline

> PCAP → Suricata → CICFlowMeter → preprocessing → Stage 1 (binary) → Stage 2 (multiclass) → alert aggregation → dashboard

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
- Stage 2 (multiclass): 0.9023 macro F1 over 14 attack types.

## Live lab experiment

Attacks from Kali Linux in VMware against OWASP Juice Shop (Docker): Hydra brute force, OWASP ZAP scan, and hping3 SYN flood. All three captures were classified as benign by the ML stages. Analysis: distribution shift (loopback capture versus the Ethernet-based training data) and flow features that cannot see payloads. Suricata signatures are the complementary layer for payload-level attacks.

## Limitations

- The ML stages are trained on public datasets; lab traffic differs from them, and all three lab attacks were missed.
- Stage 1 uses a lowered threshold (0.2) to miss fewer attacks; the cost is more benign flows being flagged (false positives).
- Stage 2 labels a flow `ATTACK_UNCERTAIN` when its top attack probability is below 0.005, a floor chosen empirically so that rare classes (e.g. SQL Injection with 17 samples, Infiltration with 29) are not all pushed to uncertain; their low confidence points to the need for more real-world training data.
- The dashboard demo runs on synthetic PCAPs (`generate_pcap.py`), so its BENIGN share (73-75%) reflects that fixed attack mix, not natural traffic.
- This repository is not self-contained: the scripts expect model files and `AI/prepare_lab_csv.py` outside the repo. Set `MODEL_DIR`, `BINARY_MODEL` and `BINARY_LE` as environment variables.