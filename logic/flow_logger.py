"""
flow_logger.py — Shared CSV log writer for live flow predictions.

Consumed by:
  live_capture.py  — appends one row per completed flow
  dashboard.py     — reads the CSV for live monitoring display

The log file path is the single source of truth for both sides.
"""

import csv
import os
import threading
from datetime import datetime

# ─────────────────────────────────────────────
# Path — resolve relative to this file's dir
# ─────────────────────────────────────────────
_BASE    = os.path.dirname(os.path.abspath(__file__))
LOG_DIR  = os.path.join(_BASE, "logs")
LOG_PATH = os.path.join(LOG_DIR, "live_predictions.csv")

# Column contract — order matters for CSV header
COLUMNS = [
    "timestamp",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "packet_count",
    "total_bytes",
    "flow_duration_ms",
    "prediction",
    "confidence",
    "action_taken",
]

_write_lock = threading.Lock()


def _ensure_header() -> None:
    """Create the log file with header if it doesn't exist yet."""
    os.makedirs(LOG_DIR, exist_ok=True)
    if not os.path.exists(LOG_PATH):
        with open(LOG_PATH, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=COLUMNS)
            writer.writeheader()


def append_flow(
    *,
    src_ip:          str,
    dst_ip:          str,
    src_port:        int,
    dst_port:        int,
    protocol:        int,
    packet_count:    int,
    total_bytes:     int,
    flow_duration_ms: float,
    prediction:      str,
    confidence:      float | None = None,
    action_taken:    str  = "allowed",
) -> None:
    """
    Append one flow prediction row to logs/live_predictions.csv.

    Thread-safe — called from the flow_monitor daemon thread.

    Parameters
    ----------
    confidence   : float in [0, 1] or None if model has no predict_proba.
    action_taken : one of:
                     "allowed"           — benign, no block attempted
                     "dry_run_block"     — would have been blocked (DRY_RUN=True)
                     "blocked"           — firewall rule written
                     "already_blocked"   — duplicate, rule already existed
                     "skipped:<reason>"  — safety whitelist prevented block
                     "error:<reason>"    — netsh or prediction failed
    """
    _ensure_header()

    row = {
        "timestamp":        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "src_ip":           src_ip,
        "dst_ip":           dst_ip,
        "src_port":         src_port,
        "dst_port":         dst_port,
        "protocol":         protocol,
        "packet_count":     packet_count,
        "total_bytes":      total_bytes,
        "flow_duration_ms": round(flow_duration_ms, 1),
        "prediction":       prediction,
        "confidence":       round(confidence, 4) if confidence is not None else "",
        "action_taken":     action_taken,
    }

    with _write_lock:
        with open(LOG_PATH, "a", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=COLUMNS)
            writer.writerow(row)
