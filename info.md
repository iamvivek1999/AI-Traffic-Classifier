# Project Info — AI-Powered Network Traffic Classifier

> Living document. Updated after every development session.  
> Last updated: 2026-05-05

---

## What This Project Does

A **real-time AI-powered Intrusion Detection & Prevention System (IDS/IPS)** for Windows.

It watches network traffic, groups packets into flows, classifies each flow using a trained Random Forest model, automatically blocks malicious source IPs via the Windows Firewall, and streams all decisions live to a **Next.js web dashboard** via a FastAPI backend.

---

## Full System Flow Diagram

```
 Network Interface (NIC)  OR  Synthetic Flows (--test)
         │
         │  raw packets / synthetic dicts
         ▼
 ┌───────────────────┐
 │  live_capture.py  │  ← Scapy sniff loop (packet_handler)
 │                   │    • extract 5-tuple
 │  flow_monitor()   │    • accumulate per-flow stats
 │  (daemon thread)  │    • evict flows idle >= 10 s
 └──────────┬────────┘
            │  completed flow dict
            ▼
 ┌──────────────────────────┐
 │  convert_flow_to_        │  ← in live_capture.py
 │  features(flow)          │
 │                          │    Maps raw flow stats
 │                          │    → 40-column feature dict
 │                          │      (NF-CSE-CIC-IDS2018-V2 schema)
 └──────────┬───────────────┘
            │  feature dict (40 columns)
            ▼
 ┌──────────────────────────┐
 │  live_predict.py         │
 │  predict_flow(features)  │
 │    1. validate() — all   │
 │       40 cols present    │
 │    2. reorder columns    │
 │    3. scaler.transform() │
 │    4. model.predict()    │
 │    5. label_encoder      │
 │       .inverse_transform │
 │    → (label, confidence) │
 └──────────┬───────────────┘
            │
    ┌───────┴────────┐
    │ is_malicious?  │
    └───────┬────────┘
            │ YES
            ▼
 ┌──────────────────────────┐
 │  firewall_blocker.py     │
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
 └──────────┬───────────────┘
            │  action_taken string
            ▼
 ┌──────────────────────────┐
 │  flow_logger.py          │
 │  append_flow(...)        │  → logs/live_predictions.csv
 └──────────┬───────────────┘
            │
            ▼
 ┌──────────────────────────┐
 │  api_server.py           │  ← FastAPI (port 8000)
 │                          │
 │  GET  /api/live/stream   │  ← SSE — tails CSV every 2s
 │  GET  /api/live          │  ← last N rows as JSON
 │  POST /api/batch         │  ← file upload → predict_traffic()
 │  GET  /api/performance   │  ← base64 graph images
 │  GET  /api/status        │  ← health check
 └──────────┬───────────────┘
            │
            ▼
 ┌──────────────────────────┐
 │  frontend/ (port 3000)   │  ← Next.js 16 + TypeScript
 │                          │
 │  🔴 Live Monitoring      │  ← SSE hook, KPI cards, tables
 │  📂 Batch Prediction     │  ← drag-drop upload, results
 │  📊 Model Performance    │  ← graph image gallery
 └──────────────────────────┘
```

---

## Training Pipeline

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
| `logic/main.py` | CLI entry — `--train`, `--extract`, `--predict`, `--dashboard` (launches uvicorn) |
| `logic/api_server.py` | FastAPI backend — REST + SSE endpoints consumed by the Next.js frontend |
| `logic/live_capture.py` | Packet capture, flow aggregation, feature extraction, predict+block+log orchestration |
| `logic/live_predict.py` | Loads saved artifacts, validates 40-col contract, runs inference, returns `(label, confidence)` |
| `logic/firewall_blocker.py` | Safe IP blocking facade — dry-run by default, full safety whitelist |
| `logic/flow_logger.py` | Thread-safe CSV appender — one row per flow to `logs/live_predictions.csv` |
| `logic/src/preprocess.py` | Dataset cleaning, feature selection, scaler fitting, contract save |
| `logic/src/train_model.py` | Multi-model comparison, hyperparameter tuning, artifact saving |
| `logic/src/block_ip.py` | Low-level `IPBlocker` class — netsh subprocess wrapper |
| `logic/src/feature_extraction.py` | PCAP → flow CSV (offline, uses PyShark) |
| `logic/src/predict.py` | Batch CSV/PCAP inference |
| `logic/src/visualize.py` | Matplotlib/Seaborn chart generators |
| `logic/src/utils.py` | Shared `setup_logger()` factory |
| `logic/models/feature_names.json` | **Single source of truth** for feature column order |
| `frontend/src/app/page.tsx` | Next.js SPA — three-tab dashboard (Live / Batch / Performance) |
| `frontend/src/app/globals.css` | Premium light-theme design system |
| `frontend/src/app/api-types.ts` | TypeScript types for all API responses |

---

## Feature Contract

The model was trained on **40 features** from the NF-CSE-CIC-IDS2018-V2 schema.

`models/feature_names.json` is written at the end of every training run and read by `live_predict.py` at startup — it is the **single source of truth** preventing training/inference mismatches.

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
| `API_PORT` | `api_server.py` via CLI | `8000` | FastAPI server port |

---

## API Reference (`api_server.py`)

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/status` | Health check — `log_exists`, `row_count` |
| `GET` | `/api/live?limit=200` | Last N rows of CSV as JSON array |
| `GET` | `/api/live/stream` | SSE — sends new rows every 2 s |
| `POST` | `/api/batch` | Multipart upload → `predict_traffic()` → JSON |
| `GET` | `/api/performance` | Graph images as base64 PNG data-URIs |
| `GET` | `/docs` | Swagger interactive API docs |

---

## Frontend — Next.js Dashboard

**Stack:** Next.js 16 · React 19 · TypeScript · Vanilla CSS (no Tailwind, no component library)

**Theme:** Premium light (slate white `#f0f4f8` + indigo `#4f46e5` accent + rose threat colour)

**Tabs:**

| Tab | Data source | Refresh |
|---|---|---|
| 🔴 Live Monitoring | `GET /api/live/stream` (SSE) | Real-time (server push) |
| 📂 Batch Prediction | `POST /api/batch` | On upload |
| 📊 Model Performance | `GET /api/performance` | On tab open |

**Live Monitoring shows:**
- 5 KPI metric cards (Total / Benign / Malicious / Blocked / Last Seen)
- Malicious & Blocked flows alert table (last 20)
- Traffic label distribution bar chart
- Top malicious source IPs bar chart
- Latest 50 flows full table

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
| Alert persistence / DB logging | Not yet | Logs go to `logic/logs/` CSV only |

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
| 2026-05-04 | `dashboard.py` v2 — Streamlit dashboard (Live Monitoring, Batch, Performance) |
| 2026-05-04 | `live_capture.py` v6 — TEST_MODE flag, 8 SYNTHETIC_FLOWS, argparse CLI |
| 2026-05-04 | Light/dark theme toggle added to Streamlit dashboard |
| 2026-05-05 | **Streamlit removed** — replaced with Next.js 16 + TypeScript frontend |
| 2026-05-05 | `api_server.py` — new FastAPI backend (REST + SSE endpoints) |
| 2026-05-05 | `main.py` updated — `--dashboard` now launches uvicorn instead of streamlit |
| 2026-05-05 | `requirements.txt` updated — `streamlit` → `fastapi`, `uvicorn[standard]`, `python-multipart` |
| 2026-05-05 | `frontend/` — full Next.js SPA with premium light theme (Inter + indigo palette) |
| 2026-05-05 | Hydration mismatch fixed — `suppressHydrationWarning` on `<body>` |
| 2026-05-05 | Cleanup — removed `dashboard.py`, boilerplate SVGs, unused `capture.py` |
| 2026-05-05 | `README.md` + `info.md` rewritten to reflect new architecture |
