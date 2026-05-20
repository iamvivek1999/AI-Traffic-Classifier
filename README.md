# AI-Powered Network Traffic Classifier

> Real-time ML-powered network intrusion detection and automatic threat blocking on Windows.

---

## Project Objective

Build an end-to-end **AI-powered Intrusion Detection & Prevention System (IDS/IPS)** that:

1. **Captures** live network packets using Scapy
2. **Groups** packets into bidirectional flows (5-tuple keyed)
3. **Extracts** 40 statistical features per flow matching the NF-CSE-CIC-IDS2018-V2 training schema
4. **Classifies** each flow as *Benign* or a specific attack type using a trained Random Forest model
5. **Blocks** malicious source IPs automatically via the Windows Firewall (`netsh`)
6. **Logs** every decision to a CSV file streamed live to a **Next.js dashboard** via FastAPI + Server-Sent Events

Designed for use in **academic lab environments** only. Run only on networks you own or have explicit authorisation to monitor.

---

## Architecture

```
 NIC (live)  OR  Synthetic flows (--test)
         │
         ▼
 live_capture.py        ← packet sniffing / flow grouping
         │  completed flow dict
         ▼
 convert_flow_to_features()   ← 40-feature extraction
         │
         ▼
 live_predict.py        ← model.predict() + predict_proba()
         │  (label, confidence)
         ▼
 firewall_blocker.py    ← safety checks → netsh (if malicious)
         │  action_taken
         ▼
 flow_logger.py         ← append row to logs/live_predictions.csv
         │
         ▼
 api_server.py          ← FastAPI: REST + SSE endpoints (port 8000)
         │
         ▼
 frontend/              ← Next.js 16 app (port 3000)
         ├── 🔴 Live Monitoring   — SSE-driven real-time table + charts
         ├── 📂 Batch Prediction  — file upload → offline inference
         └── 📊 Model Performance — training graph images
```

---

## Project Structure

```
AI-Traffic-Classifier/
├── dataset/                          # Place NF-CSE-CIC-IDS2018-V2.csv here
├── frontend/                         # Next.js 16 + TypeScript dashboard
│   ├── src/app/
│   │   ├── page.tsx                  # SPA — Live Monitoring / Batch / Performance tabs
│   │   ├── globals.css               # Premium light-theme design system
│   │   ├── layout.tsx                # Root layout (Inter font, SEO meta)
│   │   └── api-types.ts              # TypeScript types for API responses
│   └── package.json
├── logic/                            # Core ML + capture engine
│   ├── main.py                       # CLI entry point (--train / --extract / --predict / --dashboard)
│   ├── api_server.py                 # FastAPI server — REST + SSE endpoints
│   ├── live_capture.py               # Live capture, test mode, predict & block orchestrator
│   ├── live_predict.py               # Loads model artifacts, validates & runs inference → (label, confidence)
│   ├── firewall_blocker.py           # Safe Windows Firewall blocking (dry-run by default)
│   ├── flow_logger.py                # Thread-safe CSV writer → logs/live_predictions.csv
│   ├── models/                       # Auto-generated on --train
│   │   ├── traffic_model.pkl
│   │   ├── scaler.pkl
│   │   ├── label_encoder.pkl
│   │   └── feature_names.json        # Authoritative 40-column feature contract
│   ├── src/
│   │   ├── preprocess.py
│   │   ├── train_model.py
│   │   ├── predict.py
│   │   ├── feature_extraction.py
│   │   ├── block_ip.py
│   │   ├── visualize.py
│   │   └── utils.py
│   ├── results/graphs/               # Confusion matrix, ROC, feature importance plots
│   ├── logs/
│   │   └── live_predictions.csv      # Live flow log (written by capture, read by API)
│   └── pcap/
└── requirements.txt
```

---

## Setup

```bash
# Python 3.10+ required
pip install -r requirements.txt

# Node.js 18+ required for frontend
cd frontend
npm install

# For live capture only — install Npcap:
# https://npcap.com/#download  (check "WinPcap API-compatible Mode")
```

---

## How to Train the Model

```bash
cd logic
python main.py --train ..\dataset\NF-CSE-CIC-IDS2018-V2.csv
```

What happens:
- Loads 50,000 rows, drops `Attack` column (leakage prevention)
- Applies `VarianceThreshold` feature selection
- Saves the exact 40-column contract to `models/feature_names.json`
- Compares 6 classifiers, tunes the winner with GridSearchCV
- Saves `traffic_model.pkl`, `scaler.pkl`, `label_encoder.pkl`
- Generates evaluation charts in `results/graphs/`

---

## How to Run the Dashboard (Recommended)

Run **three terminals** simultaneously:

```bash
# Terminal 1 — FastAPI backend
cd logic
python -m uvicorn api_server:app --reload --port 8000

# Terminal 2 — Next.js frontend
cd frontend
npm run dev
# Opens http://localhost:3000

# Terminal 3 — Generate traffic data
cd logic
python live_capture.py --test      # safe synthetic flows (no admin needed)
python live_capture.py --live      # real packets (Npcap + Admin required)
```

Or use the CLI shortcut (starts only the API server):
```bash
cd logic
python main.py --dashboard
```

**Dashboard tabs:**
| Tab | What it shows |
|---|---|
| 🔴 Live Monitoring | SSE-streamed KPI cards, alert table, bar charts — updates in real time |
| 📂 Batch Prediction | Drag-and-drop PCAP/CSV upload → offline inference results |
| 📊 Model Performance | Confusion matrix, ROC curve, feature importance, model comparison |

---

## How to Run Live Capture

> ⚠️ Only capture on networks you own or have explicit authorisation to monitor.

```bash
cd logic

# Safe test mode (default — no Npcap or admin rights required)
python live_capture.py
python live_capture.py --test

# Live mode — sniff real packets (requires Npcap + run as Administrator)
python live_capture.py --live

# Live mode on a specific network interface
python live_capture.py --live --iface "Wi-Fi"
python live_capture.py --live --iface "Ethernet"
```

---

## How to Enable Real Blocking

By default, **DRY_RUN = True** — firewall rules are printed but never written.

To enable real blocking:

1. Open `logic/firewall_blocker.py`
2. Change line 39:
   ```python
   DRY_RUN = False
   ```
3. Run `live_capture.py --live` **as Administrator** (right-click → Run as Administrator)

Rules created are named `AI-Traffic-Block-<ip>` and appear in Windows Defender Firewall.

---

## ⚠️ Safety Warning

> **Academic / Lab Use Only**
>
> - Only run `--live` mode on networks you **own** or have **written permission** to monitor.
> - Only enable `DRY_RUN = False` on your **own isolated lab machine**.
> - The firewall blocking module has a built-in safety whitelist (loopback, gateway, own IPs) to prevent self-blocking.
> - Never deploy this tool on production or shared networks without proper authorisation.

---

## API Endpoints (`api_server.py` — port 8000)

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/status` | Health check — log file existence + row count |
| `GET` | `/api/live?limit=200` | Last N rows of `live_predictions.csv` as JSON |
| `GET` | `/api/live/stream` | SSE stream — pushes new rows as they appear |
| `POST` | `/api/batch` | Upload PCAP/CSV → run `predict_traffic()` → return JSON |
| `GET` | `/api/performance` | Base64-encoded training graph images |
| `GET` | `/docs` | Interactive Swagger UI |

---

## Live Predictions CSV (`logs/live_predictions.csv`)

| Column | Type | Example |
|---|---|---|
| `timestamp` | datetime | `2026-05-04 19:44:01` |
| `src_ip` | str | `45.33.32.156` |
| `dst_ip` | str | `192.168.1.100` |
| `src_port` | int | `6667` |
| `dst_port` | int | `80` |
| `protocol` | int | `6` (TCP) |
| `packet_count` | int | `4800` |
| `total_bytes` | int | `614400` |
| `flow_duration_ms` | float | `12000.0` |
| `prediction` | str | `DoS attacks-LOIC-HTTP` |
| `confidence` | float/blank | `0.9871` |
| `action_taken` | str | `dry_run_block` |

`action_taken` values:

| Value | Meaning |
|---|---|
| `allowed` | Benign prediction, no block |
| `dry_run_block` | Malicious, DRY_RUN=True — would block |
| `blocked` | Firewall rule written (DRY_RUN=False) |
| `already_blocked` | Rule already exists |
| `skipped:<reason>` | Safety check prevented block |
| `error:<reason>` | netsh command failed |

---

## Model Results (v2 — leakage-free)

| Model | Accuracy |
|---|---|
| Random Forest *(selected)* | **99.56%** |
| Logistic Regression | 99.98%* |
| Support Vector Machine | 99.98%* |
| Neural Network | 99.98%* |
| K-Nearest Neighbors | 99.97%* |

> \* Earlier run included `Attack` column (label leakage). v2 results are accurate.

---

## Safety — What Is Never Blocked

`firewall_blocker.py` enforces these checks before any rule is written:

| IP Type | Example | Action |
|---|---|---|
| Loopback | `127.0.0.1`, `::1` | Skip |
| Unspecified | `0.0.0.0` | Skip |
| Multicast / Broadcast | `224.0.0.1`, `255.255.255.255` | Skip |
| Link-local | `169.254.x.x` | Skip |
| Own machine IPs | auto-detected at startup | Skip |
| Likely gateway | `*.*.*.1`, `*.*.*.254` | Skip |
| Already blocked | same rule name exists | `already_blocked` |
| Invalid / empty | `""`, `not-an-ip` | Skip |

---

## Troubleshooting

### Scapy permission error
```
PermissionError: [Errno 1] Operation not permitted
```
**Fix:** Run terminal as Administrator. Right-click → Run as Administrator.

### Npcap not found / no interfaces
```
OSError: libpcap/WinPcap not found
```
**Fix:** Download and install Npcap from https://npcap.com/#download  
Check **"WinPcap API-compatible Mode"** during installation.

### netsh requires Administrator
```
The requested operation requires elevation.
```
**Fix:** Run `live_capture.py --live` as Administrator. Note: DRY_RUN=True does not require admin.

### Feature mismatch error
```
ValueError: Feature mismatch — N MISSING feature(s): [...]
```
**Fix:** Re-train the model with `python main.py --train ...` to regenerate `models/feature_names.json`.  
The contract must match between training and inference.

### Dashboard shows "No live traffic yet"
**Fix:** Start the capture engine first:
```bash
python live_capture.py --test   # or --live
```
The frontend polls `api_server.py` which reads `logs/live_predictions.csv`.  
If the file exists but is empty, delete it and re-run the capture.

### Frontend can't reach API
```
⚠ Cannot reach API at http://localhost:8000
```
**Fix:** Start the FastAPI server in a separate terminal:
```bash
cd logic
python -m uvicorn api_server:app --reload --port 8000
```

### Wrong interface for live capture
**Fix:** List your interfaces and pass the correct name:
```python
from scapy.all import get_if_list
print(get_if_list())
```
Then: `python live_capture.py --live --iface "YourInterfaceName"`

---

## Requirements

```
# Python (logic/)
pandas · numpy · scikit-learn · scapy · matplotlib · seaborn
joblib · fastapi · uvicorn[standard] · python-multipart · pyshark

# Node.js (frontend/)
next@16 · react@19 · typescript
```
