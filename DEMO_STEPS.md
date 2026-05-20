# DEMO_STEPS.md — AI Traffic Classifier Demo Guide

> A complete walkthrough for demonstrating the project in an academic or lab setting.  
> All steps are safe and require no special hardware beyond a Windows PC with Python 3.10+ and Node.js 18+.

---

## Prerequisites

```bash
# Python dependencies
pip install -r requirements.txt

# Frontend dependencies
cd frontend && npm install
```

For live mode only: install **Npcap** from https://npcap.com/#download  
*(Check "WinPcap API-compatible Mode" during install)*

---

## Step 1 — Train the Model

> **One-time setup.** Skip if `logic/models/traffic_model.pkl` already exists.

```bash
cd logic
python main.py --train ..\dataset\NF-CSE-CIC-IDS2018-V2.csv
```

**What to expect:**
```
[INFO] Loading dataset...
[INFO] Loaded 50000 rows × N columns
[INFO] After preprocessing: 50000 rows × 40 features
[INFO] Comparing 6 models...
[INFO] Best model: RandomForestClassifier (accuracy: 0.9956)
[INFO] Saving models to logic/models/
[INFO] Saving feature contract: models/feature_names.json (40 features)
[INFO] Generating charts → results/graphs/
```

**Output files created:**
- `models/traffic_model.pkl` — trained Random Forest classifier
- `models/scaler.pkl` — StandardScaler fitted on training data
- `models/label_encoder.pkl` — maps numeric classes to label strings
- `models/feature_names.json` — 40-column feature contract (critical)
- `results/graphs/confusion_matrix.png`
- `results/graphs/feature_importance.png`
- `results/graphs/model_comparison.png`
- `results/graphs/roc_curve.png`
- `results/graphs/correlation_matrix.png`

---

## Step 2 — Run Test Mode (Safe Demo)

> No Npcap, no admin rights, no real traffic. Safe to run on any machine.

```bash
cd logic
python live_capture.py --test
```

**What happens:**
- 8 synthetic flows go through the full predict → block → log pipeline
- Flow types:
  - ✅ Benign HTTP (port 80, normal packet count)
  - ✅ Benign DNS (UDP port 53, 2 packets)
  - ✅ Benign HTTPS (port 443, TLS-like)
  - ✅ Benign SSH (port 22, moderate traffic)
  - ⚠️ DoS high-packet-rate (4800 packets, SYN-flood pattern)
  - ⚠️ DoS high-byte-volume (1.35 MB, all large packets)
  - ⚠️ Port scan (port 31337, NULL scan flags)
  - ⚠️ ICMP flood (1200 echo requests to broadcast)

**Expected console output:**
```
[INFO]  TEST MODE — processing 8 synthetic flows
[INFO] --- [1/8] Synthetic flow: Benign HTTP ---
[INFO] [PREDICTION] 203.0.113.10 -> 192.168.1.100 : Benign  (conf=0.976)
...
[WARNING] [ALERT] Malicious flow detected: 45.33.32.156 -> 192.168.1.100
[WARNING] [DRY-RUN] Would block 45.33.32.156 — set DRY_RUN=False to enable.
...
[INFO]  TEST MODE complete. Check logs/live_predictions.csv
```

**Output:** `logic/logs/live_predictions.csv` — 8 rows written.

---

## Step 3 — Start the Dashboard

Open **two additional terminals** (keep Terminal 1 from Step 2 free for capture):

**Terminal 2 — API backend:**
```bash
cd logic
python -m uvicorn api_server:app --reload --port 8000
```

Expected output:
```
INFO:     Uvicorn running on http://127.0.0.1:8000 (Press CTRL+C to quit)
INFO:     Application startup complete.
```

**Terminal 3 — Next.js frontend:**
```bash
cd frontend
npm run dev
```

Open your browser at **http://localhost:3000**

---

## Step 4 — Explore the Dashboard

### 🔴 Live Monitoring Tab

**What you'll see after running test mode:**

| Metric card | Value (example) |
|---|---|
| Total Flows | 8 |
| Benign | 4 |
| Malicious | 4 |
| Blocked / Dry-run | 4 |
| Last Seen | timestamp |

- **Traffic Label Distribution** — bar chart of prediction labels
- **Top Malicious Source IPs** — bar chart (if any malicious flows exist)
- **Malicious & Blocked Flows** — alert table with colour-coded badges
- **Latest 50 Flows** — full flow table, malicious rows highlighted in rose

> Re-run `python live_capture.py --test` to add more rows — the dashboard updates automatically via SSE (no page refresh needed).

### 📂 Batch Prediction Tab

1. Click the drop zone or drag a `.csv` / `.pcap` / `.pcapng` file onto it
2. Click **▶ Run Prediction**
3. Results appear as:
   - Label distribution bar chart
   - Summary metric cards per label
   - Full results table (first 200 rows)

### 📊 Model Performance Tab

Displays the training evaluation graphs generated in Step 1:
- Confusion Matrix
- Feature Importance
- Model Comparison
- ROC Curve
- Correlation Matrix

If no graphs exist yet, shows an empty state with the train command.

---

## Step 5 — Run Live Mode (Requires Npcap + Admin)

> ⚠️ Only do this on a network you own or have permission to monitor.

Open terminal **as Administrator**:

```bash
cd logic

# Capture on all interfaces
python live_capture.py --live

# Or on a specific interface
python live_capture.py --live --iface "Wi-Fi"
python live_capture.py --live --iface "Ethernet"
```

To find your interface names:
```python
python -c "from scapy.all import get_if_list; print(get_if_list())"
```

Traffic flows in real time. Flows complete after **10 seconds of inactivity**.  
The dashboard Live Monitoring tab updates immediately as new rows stream in.

Press `Ctrl+C` to stop.

---

## Step 6 — Enable Dry-Run vs Real Blocking

### Current behaviour (DRY_RUN = True — default)

When a malicious flow is detected:
```
[WARNING] [ALERT] Malicious flow detected: 45.33.32.156 -> 192.168.1.100
[WARNING] [DRY-RUN] Would block 45.33.32.156 — set DRY_RUN=False in firewall_blocker.py to enable.
```

The netsh command is **printed but not executed**. CSV row gets `action_taken = dry_run_block`.

### Enable real blocking (DRY_RUN = False)

1. Open `logic/firewall_blocker.py`
2. Find line ~39 and change:
   ```python
   DRY_RUN = False
   ```
3. Run `live_capture.py --live` **as Administrator**

When a malicious flow is detected:
```
[WARNING] [BLOCKED] 45.33.32.156 added to firewall (inbound block).
```

**Verify the rule:**
```powershell
netsh advfirewall firewall show rule name=AI-Traffic-Block-45.33.32.156
```

**Remove a rule manually:**
```powershell
netsh advfirewall firewall delete rule name=AI-Traffic-Block-45.33.32.156
```

---

## Step 7 — Understanding the Output

### Console Log Legend

| Prefix | Meaning |
|---|---|
| `[INFO] Flow completed:` | A flow timed out and was finalised |
| `[INFO] [PREDICTION]` | Model classified the flow |
| `[WARNING] [ALERT]` | Malicious label detected |
| `[WARNING] [BLOCKED]` | Firewall rule written (DRY_RUN=False) |
| `[WARNING] [DRY-RUN]` | Would block, but DRY_RUN=True |
| `[INFO] [SKIP]` | Safety check or duplicate prevented block |
| `[ERROR] [BLOCK FAILED]` | netsh command failed |
| `[ERROR] [PREDICTION ERROR]` | Feature contract violation |

### Dashboard Badge Reference

| Badge | Colour | Meaning |
|---|---|---|
| `✓ allowed` | Green | Benign flow — no action |
| `⚠️ dry-run` | Amber | Would block (DRY_RUN=True) |
| `🚫 blocked` | Rose | Firewall rule written |
| `🔁 already blocked` | Amber | Duplicate — rule already exists |
| `↩ skipped` | Blue | Safety whitelist prevented block |

---

## Quick Reference — All Commands

```bash
# Install Python deps
pip install -r requirements.txt

# Install frontend deps
cd frontend && npm install

# Train
cd logic
python main.py --train ..\dataset\NF-CSE-CIC-IDS2018-V2.csv

# Test mode (safe, no admin)
cd logic
python live_capture.py --test
python live_capture.py             # same as --test

# API backend
cd logic
python -m uvicorn api_server:app --reload --port 8000

# Frontend
cd frontend
npm run dev                        # http://localhost:3000

# Live capture (admin + Npcap)
cd logic
python live_capture.py --live
python live_capture.py --live --iface "Wi-Fi"

# Help
python live_capture.py --help
python main.py --help
```

---

## Troubleshooting Quick Reference

| Error | Fix |
|---|---|
| `PermissionError` on Scapy | Run terminal as Administrator |
| `libpcap/WinPcap not found` | Install Npcap from npcap.com |
| `The requested operation requires elevation` | Run as Administrator |
| `Feature mismatch` ValueError | Re-run `--train` to regenerate `feature_names.json` |
| Dashboard: "No live traffic yet" | Run `python live_capture.py --test` first |
| `Cannot reach API at http://localhost:8000` | Start `uvicorn api_server:app --port 8000` |
| Wrong interface | Run `python -c "from scapy.all import get_if_list; print(get_if_list())"` |
