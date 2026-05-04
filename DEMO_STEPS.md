# DEMO_STEPS.md — AI Traffic Classifier Demo Guide

> A complete walkthrough for demonstrating the project in an academic or lab setting.
> All steps are safe and require no special hardware beyond a Windows PC with Python 3.10+.

---

## Prerequisites

```bash
pip install -r requirements.txt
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
- `models/traffic_model.pkl` — the trained Random Forest classifier
- `models/scaler.pkl` — the StandardScaler fitted on training data
- `models/label_encoder.pkl` — maps numeric classes to label strings
- `models/feature_names.json` — the 40-column feature contract (critical)
- `results/graphs/confusion_matrix.png`
- `results/graphs/feature_importance.png`
- `results/graphs/model_comparison.png`

---

## Step 2 — Run Test Mode (Safe Demo)

> No Npcap, no admin rights, no real traffic. Safe to run on any machine.

```bash
cd logic
python live_capture.py --test
```

**What happens:**
- 8 synthetic flows are pushed through the full predict → block → log pipeline
- Flow types included:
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
[INFO] Flow completed: 203.0.113.10 -> 192.168.1.100  [proto=6  pkts=18  bytes=9216]
[INFO] [PREDICTION] 203.0.113.10 -> 192.168.1.100 : Benign  (conf=0.976)
...
[WARNING] [ALERT] Malicious flow detected: 45.33.32.156 -> 192.168.1.100
[WARNING] [DRY-RUN] Would block 45.33.32.156 — set DRY_RUN=False to enable.
...
[INFO]  TEST MODE complete. Check logs/live_predictions.csv
```

**Output file:** `logs/live_predictions.csv` — 8 rows written, one per flow.

---

## Step 3 — Open the Dashboard

Open a **second terminal**, leave the first one running (or it has finished for test mode).

```bash
cd logic
streamlit run dashboard.py
```

Browser opens automatically at **http://localhost:8501**

Navigate to: **🔴 Live Monitoring**

**What you'll see:**

| Metric | Value (example) |
|---|---|
| Total Flows | 8 |
| Benign | 4 |
| Malicious | 4 |
| Blocked / Dry-run | 4 |
| Last Seen | timestamp |

- **Label Distribution** bar chart — shows breakdown of prediction labels
- **Top Malicious Source IPs** bar chart — shows which IPs triggered alerts
- **Latest 50 Flows** table:
  - 🟢 Green rows = benign (`action_taken: allowed`)
  - 🔴 Red rows = malicious (`action_taken: dry_run_block` or `blocked`)

> Re-run `python live_capture.py --test` in the first terminal to add more rows.  
> The dashboard refreshes every 4 seconds automatically.

---

## Step 4 — Run Live Mode (Requires Npcap + Admin)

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

**What you'll see:**
```
[WARNING] LIVE MODE enabled. Ensure you have Administrator rights and Npcap installed.
[INFO] Feature contract loaded: 40 features
[INFO] Starting packet capture on all interfaces
[INFO] Press Ctrl+C to stop.
```

Traffic will flow in real time. Flows are completed after **10 seconds of inactivity**.
The dashboard updates as rows appear in the CSV.

Press `Ctrl+C` to stop.

---

## Step 5 — Enable Dry-Run vs Real Blocking

### Current behaviour (DRY_RUN = True — default)

When a malicious flow is detected:
```
[WARNING] [ALERT] Malicious flow detected: 45.33.32.156 -> 192.168.1.100
[WARNING] [DRY-RUN] Would block 45.33.32.156 — set DRY_RUN=False in firewall_blocker.py to enable.
```

The netsh command is **printed but not executed**. The CSV row gets `action_taken = dry_run_block`.

### Enable real blocking (DRY_RUN = False)

1. Open `logic/firewall_blocker.py`
2. Find line 39 and change:
   ```python
   # Before
   DRY_RUN = True

   # After
   DRY_RUN = False
   ```
3. Run `live_capture.py --live` **as Administrator**

When a malicious flow is detected:
```
[WARNING] [ALERT] Malicious flow detected: 45.33.32.156 -> 192.168.1.100
[WARNING] [BLOCKED] 45.33.32.156 added to firewall (inbound block).
```

The rule `AI-Traffic-Block-45.33.32.156` appears in Windows Defender Firewall.

**Verify the rule was created:**
```powershell
netsh advfirewall firewall show rule name=AI-Traffic-Block-45.33.32.156
```

**Remove a rule manually:**
```powershell
netsh advfirewall firewall delete rule name=AI-Traffic-Block-45.33.32.156
```

---

## Step 6 — Understanding the Output

### Console Log Legend

| Prefix | Meaning |
|---|---|
| `[INFO] Flow completed:` | A flow timed out and was finalized |
| `[INFO] [PREDICTION]` | Model classified the flow |
| `[WARNING] [ALERT]` | Malicious label detected |
| `[WARNING] [BLOCKED]` | Firewall rule written (DRY_RUN=False) |
| `[WARNING] [DRY-RUN]` | Would block, but DRY_RUN=True |
| `[INFO] [SKIP]` | Safety check or duplicate prevented block |
| `[ERROR] [BLOCK FAILED]` | netsh command failed |
| `[ERROR] [PREDICTION ERROR]` | Feature contract violation |

### CSV Column Reference

| Column | Description |
|---|---|
| `timestamp` | When the flow was finalized |
| `src_ip` / `dst_ip` | Flow endpoints |
| `src_port` / `dst_port` | Layer-4 ports |
| `protocol` | `6`=TCP, `17`=UDP, `1`=ICMP |
| `packet_count` | Total packets in this flow |
| `total_bytes` | Total bytes transferred |
| `flow_duration_ms` | Flow lifespan in milliseconds |
| `prediction` | Model output label |
| `confidence` | `predict_proba()` max value (0–1) |
| `action_taken` | What the blocker did |

### action_taken Values

| Value | Description |
|---|---|
| `allowed` | Benign — no action taken |
| `dry_run_block` | Malicious, DRY_RUN=True — simulated block |
| `blocked` | Malicious, firewall rule written |
| `already_blocked` | Rule for this IP already existed |
| `skipped:loopback` | IP is 127.0.0.1 — never blocked |
| `skipped:likely_gateway` | IP ends in .1 or .254 — never blocked |
| `skipped:whitelisted` | Own machine IP — never blocked |
| `error:...` | netsh command failed |

---

## Quick Reference — All Commands

```bash
# Install
pip install -r requirements.txt

# Train
cd logic
python main.py --train ..\dataset\NF-CSE-CIC-IDS2018-V2.csv

# Test mode (safe, no admin)
python live_capture.py --test
python live_capture.py            # same as --test

# Dashboard
streamlit run dashboard.py

# Live capture (admin + Npcap)
python live_capture.py --live
python live_capture.py --live --iface "Wi-Fi"

# Help
python live_capture.py --help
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
| Wrong interface | Run `python -c "from scapy.all import get_if_list; print(get_if_list())"` |
