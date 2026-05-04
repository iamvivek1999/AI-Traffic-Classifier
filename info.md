# Project Info — AI-Powered Network Traffic Classifier

> Living document. Updated after every development session.
> Last updated: 2026-05-04

---

## What This Project Does

This is a **real-time AI-powered Intrusion Detection & Prevention System (IDS/IPS)**.

It watches all network traffic on a Windows machine, groups packets into flows, runs each flow through a trained machine learning model to classify it as **benign or malicious**, and then **automatically blocks the source IP** via the Windows Firewall if a threat is detected.

---

## System Flow Diagram

```
 Network Interface (NIC)
         │
         │  raw packets
         ▼
 ┌───────────────────┐
 │  live_capture.py  │  ← Scapy sniff loop (packet_handler)
 │                   │
 │  packet_handler() │  ← called per packet
 │    • extract 5-tuple (src_ip, dst_ip, sport, dport, proto)
 │    • update flow dict:
 │        packet_count, total_bytes, max/min pkt len,
 │        TCP flags OR, ICMP type, size histogram buckets
 └──────────┬────────┘
            │
            │  every 2 seconds
            ▼
 ┌───────────────────┐
 │  flow_monitor()   │  ← background daemon thread
 │  (background      │
 │   thread)         │  • sweeps all active flows
 │                   │  • if flow idle >= 10 seconds → "complete"
 └──────────┬────────┘
            │
            │  completed flow dict
            ▼
 ┌──────────────────────────┐
 │  convert_flow_to_        │
 │  features(flow)          │  ← in live_capture.py
 │                          │
 │  Maps raw flow stats     │
 │  → 40-column feature     │
 │    dict (NF-CIC schema)  │
 └──────────┬───────────────┘
            │
            │  feature dict (40 columns)
            ▼
 ┌──────────────────────────┐
 │  live_predict.py         │
 │                          │
 │  predict_flow(features)  │
 │    1. validate() — check │
 │       all 40 cols exist  │
 │    2. reorder to exact   │
 │       training order     │
 │    3. scaler.transform() │
 │    4. model.predict()    │
 │    5. label_encoder.     │
 │       inverse_transform()│
 │    → label string        │
 └──────────┬───────────────┘
            │
            │  prediction label
            ▼
 ┌──────────────────────────┐
 │  is_malicious_label()?   │  ← in firewall_blocker.py
 │                          │
 │  benign / normal /       │
 │  unknown / '0' → NO      │
 │  anything else   → YES   │
 └──────────┬───────────────┘
            │
       YES  │  malicious
            ▼
 ┌──────────────────────────┐
 │  firewall_blocker.py     │
 │                          │
 │  block_ip(src_ip)        │
 │    safety checks:        │
 │    • loopback?     skip  │
 │    • multicast?    skip  │
 │    • own IP?       skip  │
 │    • gateway?      skip  │
 │    • already done? skip  │
 │                          │
 │  DRY_RUN=True  → log     │
 │  DRY_RUN=False → netsh   │
 └──────────────────────────┘
            │
            ▼
 Windows Firewall
 (inbound block rule added)
```

---

## Data Flow — Training Pipeline

```
dataset/NF-CSE-CIC-IDS2018-V2.csv   (270 MB, 3M+ rows)
         │
         │  python main.py --train ...
         ▼
 src/preprocess.py
   • read CSV (50,000 rows sample)
   • replace inf/NaN → drop rows
   • auto-detect Label column
   • DROP 'Attack' column         ← label leakage prevention
   • encode categorical cols
   • VarianceThreshold (drop zero-variance cols)
   • save models/feature_names.json  ← 40-col feature contract
   • LabelEncoder.fit(y) → save label_encoder.pkl
   • train/test split (80/20, stratified)
   • StandardScaler.fit(X_train) → save scaler.pkl
   • clip float32 overflow values
         │
         ▼
 src/train_model.py
   • compare 6 models:
       Logistic Regression
       Decision Tree
       Random Forest          ← winner (v2 run)
       K-Nearest Neighbors
       Support Vector Machine
       Neural Network (MLP)
   • GridSearchCV tune the winner (3-fold CV)
   • save traffic_model.pkl
   • generate:
       results/graphs/confusion_matrix.png
       results/graphs/roc_curve.png
       results/graphs/model_comparison.png
       results/graphs/feature_importance.png
       results/graphs/correlation_matrix.png
```

---

## Key Files & Their Roles

| File | Role |
|---|---|
| `logic/main.py` | CLI entry point — `--train`, `--extract`, `--predict`, `--dashboard` |
| `logic/live_capture.py` | Packet capture, flow aggregation, feature extraction, predict+block+log orchestration |
| `logic/live_predict.py` | Loads saved artifacts, validates 40-col contract, runs inference, returns `(label, confidence)` |
| `logic/firewall_blocker.py` | Safe IP blocking facade — dry-run by default, full safety whitelist |
| `logic/flow_logger.py` | Thread-safe CSV appender — writes one row per flow to `logs/live_predictions.csv` |
| `logic/dashboard.py` | Streamlit UI — **Live Monitoring** (auto-refresh), **Batch Prediction**, **Model Performance** |
| `logic/src/preprocess.py` | Dataset cleaning, feature selection, scaler fitting, contract save |
| `logic/src/train_model.py` | Multi-model comparison, hyperparameter tuning, artifact saving |
| `logic/src/block_ip.py` | Low-level `IPBlocker` class — netsh subprocess wrapper |
| `logic/src/feature_extraction.py` | PCAP → flow CSV (offline, uses PyShark) |
| `logic/src/predict.py` | Batch CSV/PCAP inference |
| `logic/src/visualize.py` | Matplotlib/Seaborn chart generators |
| `logic/src/utils.py` | Shared `setup_logger()` factory |
| `logic/models/feature_names.json` | **Single source of truth** for feature column order |

---

## Feature Contract

The model was trained on **40 features** from the NF-CSE-CIC-IDS2018-V2 schema (after `Attack` and zero-variance columns are removed).

`models/feature_names.json` is written at the end of every training run and read by `live_predict.py` at startup. This is the **single source of truth** that prevents training/inference mismatches.

### Feature Categories

| Category | Count | How obtained live |
|---|---|---|
| Port / Protocol | 3 | Scapy IP/TCP/UDP headers |
| Byte / Packet counts | 4 | Accumulated per flow |
| TCP flags | 3 | Bitwise OR over all packets |
| Flow duration | 1 | `last_time - start_time` × 1000 |
| Packet size stats | 6 | min, max, throughput, histogram |
| ICMP info | 2 | ICMP layer if present |
| Not live-observable | 21 | Default 0 (nProbe/CICFlowMeter needed) |

---

## Configuration Reference

| Constant | File | Default | Effect |
|---|---|---|---|
| `FLOW_TIMEOUT` | `live_capture.py` | `10` s | Idle time before flow is finalised |
| `MONITOR_INTERVAL` | `live_capture.py` | `2` s | How often monitor thread sweeps |
| `DRY_RUN` | `firewall_blocker.py` | `True` | `False` = write real firewall rules |
| `BENIGN_LABELS` | `firewall_blocker.py` | `{benign, normal, unknown, 0}` | Labels that do NOT trigger a block |
| `sample_size` | `preprocess.py` | `50000` | Rows loaded from CSV for training |

---

## Safety Guarantees

`firewall_blocker.block_ip()` will **never** block:

- `127.0.0.1`, `::1` (loopback)
- `0.0.0.0`, `::` (unspecified)
- `224.x.x.x`, `ff::/8` (multicast)
- `255.255.255.255` (broadcast)
- `169.254.x.x`, `fe80::/10` (link-local)
- All own-machine IPs (auto-detected via `socket.getaddrinfo` at startup)
- `*.*.*.1` and `*.*.*.254` in any subnet (likely default gateways)
- Any IP already blocked in this session (duplicate rule prevention)
- Empty strings, non-IP strings, or invalid addresses

---

## Known Limitations & Future Work

| Limitation | Status | Notes |
|---|---|---|
| 21 features defaulted to 0 | Accepted | Needs nProbe or CICFlowMeter integration |
| Model trained on 50k sample only | Accepted | Full 3M-row training will improve accuracy |
| Bidirectional flow merging | Not yet | Current flows are unidirectional (src→dst) |
| IPv6 support | Not yet | IP layer check is IPv4-only |
| Auto-unblock after timeout | Not yet | `IPBlocker` supports `duration_minutes` param |
| Alert persistence / DB logging | Not yet | Logs go to `logic/logs/` files only |
| Dashboard live mode | Not yet | Dashboard reads static results, not live stream |

---

## Development Log

| Date | Change |
|---|---|
| 2026-05-04 | Initial project setup — dataset, training pipeline, basic prediction |
| 2026-05-04 | Fixed dataset path bug (`logic/dataset/` vs project-root `dataset/`) |
| 2026-05-04 | Fixed float32 overflow crash in Decision Tree / Random Forest |
| 2026-05-04 | `live_capture.py` v1 — basic packet capture + flow dict |
| 2026-05-04 | `live_capture.py` v2 — flow timeout, monitor thread, thread-safe lock |
| 2026-05-04 | `live_predict.py` — fixed model filename, path-safe, MODEL_FEATURES |
| 2026-05-04 | Feature audit — discovered `Attack` label leakage in training |
| 2026-05-04 | `preprocess.py` — drops `Attack`, saves `feature_names.json` contract |
| 2026-05-04 | `live_predict.py` v2 — loads contract, validates every call, raises on mismatch |
| 2026-05-04 | `live_capture.py` v3 — full 40-feature extraction (19 live + 21 zero-default) |
| 2026-05-04 | `firewall_blocker.py` — safe blocking facade, DRY_RUN=True, 8 safety checks |
| 2026-05-04 | `live_capture.py` v4 — integrated blocker, [ALERT]/[BLOCKED]/[DRY-RUN] logging |
| 2026-05-04 | `flow_logger.py` — new shared CSV writer module (thread-safe, auto-header) |
| 2026-05-04 | `live_predict.py` v3 — returns `(label, confidence)` tuple with `predict_proba` |
| 2026-05-04 | `live_capture.py` v5 — appends one CSV row per flow via `flow_logger.append_flow()` |
| 2026-05-04 | `dashboard.py` v2 — Live Monitoring page: metrics, label chart, top-IP chart, styled table, 4s auto-refresh |
| 2026-05-04 | `live_capture.py` v6 — `TEST_MODE` flag, 8 SYNTHETIC_FLOWS, `run_test_mode()`, argparse `--test`/`--live`/`--iface` CLI |
| 2026-05-04 | `README.md` — full rewrite: objective, architecture diagram, all run commands, DRY_RUN guide, safety warning, troubleshooting section |
| 2026-05-04 | `DEMO_STEPS.md` — new 6-step demo guide: train → test → dashboard → live → blocking → output explanation |
