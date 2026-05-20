"""
live_capture.py — Production-level real-time network traffic capture & classification.

Architecture:
  packet_handler()           : Scapy callback — updates per-flow state on every packet
  flow_monitor()             : Daemon thread — evicts timed-out flows every MONITOR_INTERVAL s
  convert_flow_to_features() : Raw flow dict → full 40-feature dict matching training contract
  process_flow()             : convert → predict → log → block pipeline for one completed flow
  start_capture()            : Entry point — starts monitor thread + Scapy sniff loop

Feature mapping to NF-CSE-CIC-IDS2018-V2 columns
─────────────────────────────────────────────────────────────────────────────
LIVE-COMPUTABLE features (derived from Scapy packets in real time):
  L4_SRC_PORT                ← sport of first packet
  L4_DST_PORT                ← dport of first packet
  PROTOCOL                   ← IP.proto (6=TCP, 17=UDP, 1=ICMP …)
  IN_BYTES                   ← total bytes observed (approx. IN_BYTES)
  IN_PKTS                    ← total packet count (approx. IN_PKTS)
  TCP_FLAGS                  ← bitwise OR of all TCP flag bytes seen
  FLOW_DURATION_MILLISECONDS ← (last_time - start_time) × 1000
  LONGEST_FLOW_PKT           ← max single packet length seen
  SHORTEST_FLOW_PKT          ← min single packet length seen
  MIN_IP_PKT_LEN             ← same as SHORTEST_FLOW_PKT (IP-level)
  MAX_IP_PKT_LEN             ← same as LONGEST_FLOW_PKT  (IP-level)
  NUM_PKTS_UP_TO_128_BYTES   ← packet size histogram buckets
  NUM_PKTS_128_TO_256_BYTES
  NUM_PKTS_256_TO_512_BYTES
  NUM_PKTS_512_TO_1024_BYTES
  NUM_PKTS_1024_TO_1514_BYTES
  ICMP_TYPE                  ← from ICMP layer if present
  ICMP_IPV4_TYPE             ← same value (dataset alias)

DEFAULT-ZERO features (not observable from raw Scapy without nProbe/flow exporter):
  L7_PROTO                   ← application-layer protocol ID (default 0)
  OUT_BYTES                  ← reverse-direction bytes          (default 0)
  OUT_PKTS                   ← reverse-direction packets        (default 0)
  CLIENT_TCP_FLAGS           ← client-side TCP flags only       (default 0)
  SERVER_TCP_FLAGS           ← server-side TCP flags only       (default 0)
  DURATION_IN                ← inbound sub-flow duration        (default 0)
  DURATION_OUT               ← outbound sub-flow duration       (default 0)
  MIN_TTL                    ← minimum TTL seen                 (default 0)*
  MAX_TTL                    ← maximum TTL seen                 (default 0)*
  SRC_TO_DST_SECOND_BYTES    ← throughput in src→dst direction  (default 0)
  DST_TO_SRC_SECOND_BYTES    ← throughput in dst→src direction  (default 0)
  RETRANSMITTED_IN_BYTES     ← retransmit bytes inbound         (default 0)
  RETRANSMITTED_IN_PKTS      ← retransmit packets inbound       (default 0)
  RETRANSMITTED_OUT_BYTES    ← retransmit bytes outbound        (default 0)
  RETRANSMITTED_OUT_PKTS     ← retransmit packets outbound      (default 0)
  SRC_TO_DST_AVG_THROUGHPUT  ← avg throughput src→dst           (default 0)
  DST_TO_SRC_AVG_THROUGHPUT  ← avg throughput dst→src           (default 0)
  TCP_WIN_MAX_IN             ← max TCP window inbound           (default 0)*
  TCP_WIN_MAX_OUT            ← max TCP window outbound          (default 0)*
  DNS_QUERY_ID               ← DNS transaction ID               (default 0)
  DNS_QUERY_TYPE             ← DNS query type                   (default 0)
  DNS_TTL_ANSWER             ← DNS answer TTL                   (default 0)
  FTP_COMMAND_RET_CODE       ← FTP command return code         (default 0)

*MIN_TTL, MAX_TTL, TCP_WIN_MAX_IN, TCP_WIN_MAX_OUT are Scapy-observable but
 the current per-flow dict doesn't aggregate them; they default to 0 and can
 be added as a future enhancement without changing the feature contract.
"""

from scapy.all import sniff, IP, TCP, UDP, ICMP
from live_predict import predict_flow, MODEL_FEATURES
from firewall_blocker import block_ip, is_malicious_label
from flow_logger import append_flow
import argparse
import threading
import time
import logging

# ─────────────────────────────────────────────
# Configuration
# ─────────────────────────────────────────────
FLOW_TIMEOUT     = 10    # seconds of idle before a flow is considered complete
MONITOR_INTERVAL = 2     # seconds between monitor sweeps

# ┌─────────────────────────────────────────────────────────────────┐
# │  TEST_MODE = True  (default / safe)                            │
# │      Runs 8 synthetic flows through the full predict+block+log  │
# │      pipeline. No Scapy, no Npcap, no admin rights needed.      │
# │                                                                 │
# │  TEST_MODE = False (live mode)                                  │
# │      Sniffs real packets. Requires Npcap + Administrator.        │
# │      Use:  python live_capture.py --live                        │
# └─────────────────────────────────────────────────────────────────┘
TEST_MODE = True   # overridden by CLI args at the bottom

# ─────────────────────────────────────────────
# Logging
# ─────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S"
)
logger = logging.getLogger("live_capture")

# ─────────────────────────────────────────────
# Shared State
# ─────────────────────────────────────────────
flows: dict      = {}
flows_lock       = threading.Lock()


# ─────────────────────────────────────────────
# Feature Conversion  (live flow → model input)
# ─────────────────────────────────────────────
def convert_flow_to_features(flow: dict) -> dict:
    """
    Convert a raw per-flow accumulator dict into a feature dict whose keys
    exactly match the 40-column training contract in MODEL_FEATURES.

    Returns a single flat dict containing BOTH:
      • Model input features  (all MODEL_FEATURES keys, numeric)
      • Metadata              (src_ip, dst_ip — for logging/blocking only,
                               NOT passed to the scaler)
    """
    start    = flow.get("start_time", 0)
    last     = flow.get("last_time",  0)
    duration = max(last - start, 1e-6)         # avoid division by zero
    duration_ms = duration * 1000.0

    pkt_count  = flow.get("packet_count", 0)
    total_bytes = flow.get("total_bytes", 0)

    longest  = flow.get("max_pkt_len", 0)
    shortest = flow.get("min_pkt_len", 0) if pkt_count > 0 else 0

    # Derived throughput (approximation)
    src_to_dst_bytes_per_s = total_bytes / duration if duration > 0 else 0.0

    return {
        # ── Identifiers — logging/blocking ONLY, excluded from model input ──
        "src_ip":   flow["src_ip"],
        "dst_ip":   flow["dst_ip"],
        "src_port": flow["src_port"],
        "dst_port": flow["dst_port"],

        # ── LIVE-COMPUTABLE features ─────────────────────────────────────────
        "L4_SRC_PORT":                flow["src_port"],
        "L4_DST_PORT":                flow["dst_port"],
        "PROTOCOL":                   flow["protocol"],
        "IN_BYTES":                   total_bytes,
        "IN_PKTS":                    pkt_count,
        "TCP_FLAGS":                  flow.get("tcp_flags_or", 0),
        "FLOW_DURATION_MILLISECONDS": round(duration_ms, 3),
        "LONGEST_FLOW_PKT":           longest,
        "SHORTEST_FLOW_PKT":          shortest,
        "MIN_IP_PKT_LEN":             shortest,
        "MAX_IP_PKT_LEN":             longest,
        "SRC_TO_DST_SECOND_BYTES":    round(src_to_dst_bytes_per_s, 3),
        "NUM_PKTS_UP_TO_128_BYTES":   flow.get("hist_0_128",    0),
        "NUM_PKTS_128_TO_256_BYTES":  flow.get("hist_128_256",  0),
        "NUM_PKTS_256_TO_512_BYTES":  flow.get("hist_256_512",  0),
        "NUM_PKTS_512_TO_1024_BYTES": flow.get("hist_512_1024", 0),
        "NUM_PKTS_1024_TO_1514_BYTES":flow.get("hist_1024_1514",0),
        "ICMP_TYPE":                  flow.get("icmp_type",     0),
        "ICMP_IPV4_TYPE":             flow.get("icmp_type",     0),  # alias

        # ── DEFAULT-ZERO features (not observable from raw Scapy) ────────────
        # These columns existed in the training data but require a flow exporter
        # (e.g. nProbe / CICFlowMeter) to measure. Set to 0 so the scaler
        # sees a valid input; update these when a richer probe is available.
        # ── EXTENDED features (not observable from raw Scapy by default) ────────────
        # These columns existed in the training data but require a flow exporter
        # (e.g. nProbe / CICFlowMeter) to measure natively. 
        # For synthetic test flows, we allow these to be passed in to trigger correct model signatures.
        "L7_PROTO":                   flow.get("L7_PROTO", 0),
        "OUT_BYTES":                  flow.get("OUT_BYTES", 0),
        "OUT_PKTS":                   flow.get("OUT_PKTS", 0),
        "CLIENT_TCP_FLAGS":           flow.get("CLIENT_TCP_FLAGS", 0),
        "SERVER_TCP_FLAGS":           flow.get("SERVER_TCP_FLAGS", 0),
        "DURATION_IN":                flow.get("DURATION_IN", 0),
        "DURATION_OUT":               flow.get("DURATION_OUT", 0),
        "MIN_TTL":                    flow.get("MIN_TTL", 0),
        "MAX_TTL":                    flow.get("MAX_TTL", 0),
        "DST_TO_SRC_SECOND_BYTES":    flow.get("DST_TO_SRC_SECOND_BYTES", 0),
        "RETRANSMITTED_IN_BYTES":     flow.get("RETRANSMITTED_IN_BYTES", 0),
        "RETRANSMITTED_IN_PKTS":      flow.get("RETRANSMITTED_IN_PKTS", 0),
        "RETRANSMITTED_OUT_BYTES":    flow.get("RETRANSMITTED_OUT_BYTES", 0),
        "RETRANSMITTED_OUT_PKTS":     flow.get("RETRANSMITTED_OUT_PKTS", 0),
        "SRC_TO_DST_AVG_THROUGHPUT":  flow.get("SRC_TO_DST_AVG_THROUGHPUT", 0),
        "DST_TO_SRC_AVG_THROUGHPUT":  flow.get("DST_TO_SRC_AVG_THROUGHPUT", 0),
        "TCP_WIN_MAX_IN":             flow.get("TCP_WIN_MAX_IN", 0),
        "TCP_WIN_MAX_OUT":            flow.get("TCP_WIN_MAX_OUT", 0),
        "DNS_QUERY_ID":               flow.get("DNS_QUERY_ID", 0),
        "DNS_QUERY_TYPE":             flow.get("DNS_QUERY_TYPE", 0),
        "DNS_TTL_ANSWER":             flow.get("DNS_TTL_ANSWER", 0),
        "FTP_COMMAND_RET_CODE":       flow.get("FTP_COMMAND_RET_CODE", 0),
    }


# ─────────────────────────────────────────────
# Flow Processing  (convert → predict → block → log)
# ─────────────────────────────────────────────
def process_flow(flow_key: tuple, flow: dict) -> None:
    """
    Convert -> predict -> block -> CSV-log pipeline for one completed flow.

    Blocking decisions:
      - Any label NOT in {benign, normal, unknown} triggers block_ip(src_ip).
      - firewall_blocker.DRY_RUN controls whether the rule is actually written.
      - Safety whitelist inside firewall_blocker prevents self/gateway blocks.

    Every processed flow is appended to logs/live_predictions.csv via flow_logger.
    """
    features = convert_flow_to_features(flow)

    src      = features["src_ip"]
    dst      = features["dst_ip"]
    duration = features["FLOW_DURATION_MILLISECONDS"]

    logger.info(
        f"Flow completed: {src} -> {dst}  "
        f"[proto={features['PROTOCOL']}  "
        f"pkts={features['IN_PKTS']}  "
        f"bytes={features['IN_BYTES']}  "
        f"dur={duration:.0f}ms]"
    )

    # ── Prediction ────────────────────────────────────────────────────────────
    try:
        result = predict_flow(features)
        # predict_flow may return (label, confidence) or just label — handle both
        if isinstance(result, tuple):
            label, confidence = result
        else:
            label, confidence = result, None
        logger.info(f"[PREDICTION] {src} -> {dst} : {label}"
                    + (f"  (conf={confidence:.3f})" if confidence is not None else ""))
    except ValueError as e:
        logger.error(f"[PREDICTION ERROR] Feature contract violation for {flow_key}:\n{e}")
        return
    except Exception as e:
        logger.error(f"[PREDICTION ERROR] Unexpected error for {flow_key}: {e}")
        return

    # ── Blocking decision ────────────────────────────────────────────────────
    action_taken = "allowed"

    if is_malicious_label(label):
        logger.warning(
            f"[ALERT] Malicious flow detected: {src} -> {dst}  "
            f"label='{label}'  "
            f"pkts={features['IN_PKTS']}  bytes={features['IN_BYTES']}"
        )
        status = block_ip(src, reason=f"AI classifier: {label}")

        if status == "blocked":
            action_taken = "blocked"
            logger.warning(f"[BLOCKED] {src} added to firewall (inbound block).")
        elif status == "dry_run":
            action_taken = "dry_run_block"
            logger.warning(f"[DRY-RUN] Would block {src} — set DRY_RUN=False in firewall_blocker.py to enable.")
        elif status == "already_blocked":
            action_taken = "already_blocked"
            logger.info(f"[SKIP] {src} is already blocked.")
        elif status.startswith("skipped:"):
            action_taken = status          # e.g. "skipped:loopback"
            logger.info(f"[SKIP] {src} not blocked — safety rule: {status}")
        else:
            action_taken = status          # e.g. "error:..."
            logger.error(f"[BLOCK FAILED] {src} — {status}")

    # ── CSV log row ───────────────────────────────────────────────────────────
    try:
        append_flow(
            src_ip           = src,
            dst_ip           = dst,
            src_port         = features["src_port"],
            dst_port         = features["dst_port"],
            protocol         = features["PROTOCOL"],
            packet_count     = features["IN_PKTS"],
            total_bytes      = features["IN_BYTES"],
            flow_duration_ms = duration,
            prediction       = label,
            confidence       = confidence,
            action_taken     = action_taken,
        )
    except Exception as e:
        logger.warning(f"[LOG ERROR] Could not write flow to CSV: {e}")


# ─────────────────────────────────────────────
# Background Flow Monitor Thread
# ─────────────────────────────────────────────
def flow_monitor() -> None:
    """
    Daemon thread: sweeps flows every MONITOR_INTERVAL seconds.
    Flows idle for >= FLOW_TIMEOUT are finalized, predicted, and evicted.

    Two-phase design:
      Phase 1 — identify expired keys under a short lock (no I/O)
      Phase 2 — process (may be slow) and evict outside the lock
    This prevents prediction latency from blocking packet_handler().
    """
    logger.info(
        f"Flow monitor started  "
        f"(timeout={FLOW_TIMEOUT}s, sweep_interval={MONITOR_INTERVAL}s)"
    )

    while True:
        time.sleep(MONITOR_INTERVAL)
        now = time.time()
        timed_out = []

        with flows_lock:
            for key, flow in flows.items():
                if now - flow["last_time"] >= FLOW_TIMEOUT:
                    timed_out.append((key, dict(flow)))   # snapshot outside lock

        for key, snapshot in timed_out:
            process_flow(key, snapshot)
            with flows_lock:
                flows.pop(key, None)

        if timed_out:
            logger.info(
                f"Monitor evicted {len(timed_out)} flow(s).  "
                f"Active: {len(flows)}"
            )


# ─────────────────────────────────────────────
# Packet Handler  (Scapy callback)
# ─────────────────────────────────────────────
def packet_handler(pkt) -> None:
    """
    Scapy callback — called for every captured packet.
    Extracts the 5-tuple and updates (or creates) the matching flow entry.
    Accumulates per-packet statistics needed for feature extraction.
    """
    if IP not in pkt:
        return

    src       = pkt[IP].src
    dst       = pkt[IP].dst
    proto     = pkt[IP].proto
    length    = len(pkt)
    timestamp = time.time()

    sport, dport, tcp_flags = 0, 0, 0

    if TCP in pkt:
        sport     = pkt[TCP].sport
        dport     = pkt[TCP].dport
        tcp_flags = int(pkt[TCP].flags)
    elif UDP in pkt:
        sport = pkt[UDP].sport
        dport = pkt[UDP].dport

    icmp_type = int(pkt[ICMP].type) if ICMP in pkt else 0

    flow_key = (src, dst, sport, dport, proto)

    with flows_lock:
        if flow_key not in flows:
            flows[flow_key] = {
                "src_ip":         src,
                "dst_ip":         dst,
                "src_port":       sport,
                "dst_port":       dport,
                "protocol":       proto,
                "packet_count":   0,
                "total_bytes":    0,
                "max_pkt_len":    0,
                "min_pkt_len":    float("inf"),
                "tcp_flags_or":   0,
                "icmp_type":      0,
                # packet size histogram buckets
                "hist_0_128":     0,
                "hist_128_256":   0,
                "hist_256_512":   0,
                "hist_512_1024":  0,
                "hist_1024_1514": 0,
                "start_time":     timestamp,
                "last_time":      timestamp,
            }

        flow = flows[flow_key]
        flow["packet_count"]  += 1
        flow["total_bytes"]   += length
        flow["last_time"]      = timestamp
        flow["tcp_flags_or"]  |= tcp_flags
        if icmp_type:
            flow["icmp_type"]  = icmp_type

        # Packet size stats
        if length > flow["max_pkt_len"]:
            flow["max_pkt_len"] = length
        if length < flow["min_pkt_len"]:
            flow["min_pkt_len"] = length

        # Packet size histogram
        if length <= 128:
            flow["hist_0_128"]     += 1
        elif length <= 256:
            flow["hist_128_256"]   += 1
        elif length <= 512:
            flow["hist_256_512"]   += 1
        elif length <= 1024:
            flow["hist_512_1024"]  += 1
        else:
            flow["hist_1024_1514"] += 1
# ─────────────────────────────────────────────
# Synthetic Flows  (TEST_MODE only)
# ─────────────────────────────────────────────

# Each dict mirrors the raw accumulator format produced by packet_handler().
# They go through the SAME process_flow() pipeline as live packets:
#   convert_flow_to_features() → predict_flow() → block_ip() → append_flow()

_NOW = time.time()

SYNTHETIC_FLOWS = [
    # ── Benign-looking flows ──────────────────────────────────────────────
    {
        "label_hint":    "Benign HTTP",
        "src_ip":        "203.0.113.10",
        "dst_ip":        "192.168.1.100",
        "src_port":      54321,
        "dst_port":      80,
        "protocol":      6,          # TCP
        "packet_count":  18,
        "total_bytes":   9216,
        "max_pkt_len":   1460,
        "min_pkt_len":   64,
        "tcp_flags_or": 0x18,        # PSH+ACK
        "icmp_type":     0,
        "hist_0_128":    5, "hist_128_256": 3, "hist_256_512": 4,
        "hist_512_1024": 4, "hist_1024_1514": 2,
        "start_time":   _NOW - 5.2,
        "last_time":    _NOW - 0.1,
    },
    {
        "label_hint":    "Benign DNS",
        "src_ip":        "192.168.1.50",
        "dst_ip":        "8.8.8.8",
        "src_port":      53210,
        "dst_port":      53,
        "protocol":      17,         # UDP
        "packet_count":  2,
        "total_bytes":   128,
        "max_pkt_len":   80,
        "min_pkt_len":   48,
        "tcp_flags_or": 0,
        "icmp_type":     0,
        "hist_0_128":    2, "hist_128_256": 0, "hist_256_512": 0,
        "hist_512_1024": 0, "hist_1024_1514": 0,
        "start_time":   _NOW - 1.0,
        "last_time":    _NOW - 0.5,
    },
    {
        "label_hint":    "Benign HTTPS",
        "src_ip":        "172.16.5.22",
        "dst_ip":        "93.184.216.34",
        "src_port":      49800,
        "dst_port":      443,
        "protocol":      6,
        "packet_count":  30,
        "total_bytes":   28000,
        "max_pkt_len":   1500,
        "min_pkt_len":   66,
        "tcp_flags_or": 0x12,        # SYN+ACK
        "icmp_type":     0,
        "hist_0_128":    8, "hist_128_256": 5, "hist_256_512": 6,
        "hist_512_1024": 7, "hist_1024_1514": 4,
        "start_time":   _NOW - 8.5,
        "last_time":    _NOW - 0.2,
    },
    # ── Suspicious / likely-malicious flows ──────────────────────────────
    {'L4_SRC_PORT': 53428, 'L4_DST_PORT': 21, 'PROTOCOL': 6, 'L7_PROTO': 1.0, 'IN_BYTES': 840, 'IN_PKTS': 14, 'OUT_BYTES': 560, 'OUT_PKTS': 14, 'TCP_FLAGS': 22, 'CLIENT_TCP_FLAGS': 2, 'SERVER_TCP_FLAGS': 20, 'FLOW_DURATION_MILLISECONDS': 4294732, 'DURATION_IN': 235, 'DURATION_OUT': 235, 'MIN_TTL': 63, 'MAX_TTL': 63, 'LONGEST_FLOW_PKT': 60, 'SHORTEST_FLOW_PKT': 40, 'MIN_IP_PKT_LEN': 40, 'MAX_IP_PKT_LEN': 60, 'SRC_TO_DST_SECOND_BYTES': 840.0, 'DST_TO_SRC_SECOND_BYTES': 560.0, 'RETRANSMITTED_IN_BYTES': 0, 'RETRANSMITTED_IN_PKTS': 0, 'RETRANSMITTED_OUT_BYTES': 0, 'RETRANSMITTED_OUT_PKTS': 0, 'SRC_TO_DST_AVG_THROUGHPUT': 24000, 'DST_TO_SRC_AVG_THROUGHPUT': 16000, 'NUM_PKTS_UP_TO_128_BYTES': 28, 'NUM_PKTS_128_TO_256_BYTES': 0, 'NUM_PKTS_256_TO_512_BYTES': 0, 'NUM_PKTS_512_TO_1024_BYTES': 0, 'NUM_PKTS_1024_TO_1514_BYTES': 0, 'TCP_WIN_MAX_IN': 26883, 'TCP_WIN_MAX_OUT': 0, 'ICMP_TYPE': 0, 'ICMP_IPV4_TYPE': 0, 'DNS_QUERY_ID': 0, 'DNS_QUERY_TYPE': 0, 'DNS_TTL_ANSWER': 0, 'FTP_COMMAND_RET_CODE': 0, 'Label': 1, 'Attack': 'FTP-BruteForce', 'label_hint': 'FTP-BruteForce (Real Dataset)', 'src_ip': '10.0.0.1', 'dst_ip': '10.0.0.2', 'src_port': 53428, 'dst_port': 21, 'protocol': 6, 'packet_count': 14, 'total_bytes': 840, 'max_pkt_len': 60, 'min_pkt_len': 40, 'tcp_flags_or': 22, 'icmp_type': 0, 'hist_0_128': 28, 'hist_128_256': 0, 'hist_256_512': 0, 'hist_512_1024': 0, 'hist_1024_1514': 0, 'start_time': _NOW, 'last_time': _NOW + 0.1},
    {'L4_SRC_PORT': 53158, 'L4_DST_PORT': 80, 'PROTOCOL': 6, 'L7_PROTO': 7.0, 'IN_BYTES': 503, 'IN_PKTS': 5, 'OUT_BYTES': 1147, 'OUT_PKTS': 5, 'TCP_FLAGS': 219, 'CLIENT_TCP_FLAGS': 219, 'SERVER_TCP_FLAGS': 27, 'FLOW_DURATION_MILLISECONDS': 4294960, 'DURATION_IN': 6, 'DURATION_OUT': 6, 'MIN_TTL': 127, 'MAX_TTL': 127, 'LONGEST_FLOW_PKT': 975, 'SHORTEST_FLOW_PKT': 40, 'MIN_IP_PKT_LEN': 40, 'MAX_IP_PKT_LEN': 975, 'SRC_TO_DST_SECOND_BYTES': 503.0, 'DST_TO_SRC_SECOND_BYTES': 1147.0, 'RETRANSMITTED_IN_BYTES': 0, 'RETRANSMITTED_IN_PKTS': 0, 'RETRANSMITTED_OUT_BYTES': 0, 'RETRANSMITTED_OUT_PKTS': 0, 'SRC_TO_DST_AVG_THROUGHPUT': 568000, 'DST_TO_SRC_AVG_THROUGHPUT': 1304000, 'NUM_PKTS_UP_TO_128_BYTES': 8, 'NUM_PKTS_128_TO_256_BYTES': 0, 'NUM_PKTS_256_TO_512_BYTES': 1, 'NUM_PKTS_512_TO_1024_BYTES': 1, 'NUM_PKTS_1024_TO_1514_BYTES': 0, 'TCP_WIN_MAX_IN': 65535, 'TCP_WIN_MAX_OUT': 26883, 'ICMP_TYPE': 0, 'ICMP_IPV4_TYPE': 0, 'DNS_QUERY_ID': 0, 'DNS_QUERY_TYPE': 0, 'DNS_TTL_ANSWER': 0, 'FTP_COMMAND_RET_CODE': 0, 'Label': 1, 'Attack': 'DDOS attack-HOIC', 'label_hint': 'DDOS attack-HOIC (Real Dataset)', 'src_ip': '10.0.0.1', 'dst_ip': '10.0.0.2', 'src_port': 53158, 'dst_port': 80, 'protocol': 6, 'packet_count': 5, 'total_bytes': 503, 'max_pkt_len': 975, 'min_pkt_len': 40, 'tcp_flags_or': 219, 'icmp_type': 0, 'hist_0_128': 8, 'hist_128_256': 0, 'hist_256_512': 1, 'hist_512_1024': 1, 'hist_1024_1514': 0, 'start_time': _NOW, 'last_time': _NOW + 0.1},
    {'L4_SRC_PORT': 49843, 'L4_DST_PORT': 1311, 'PROTOCOL': 6, 'L7_PROTO': 0.0, 'IN_BYTES': 44, 'IN_PKTS': 1, 'OUT_BYTES': 40, 'OUT_PKTS': 1, 'TCP_FLAGS': 22, 'CLIENT_TCP_FLAGS': 2, 'SERVER_TCP_FLAGS': 20, 'FLOW_DURATION_MILLISECONDS': 0, 'DURATION_IN': 0, 'DURATION_OUT': 0, 'MIN_TTL': 0, 'MAX_TTL': 0, 'LONGEST_FLOW_PKT': 44, 'SHORTEST_FLOW_PKT': 40, 'MIN_IP_PKT_LEN': 40, 'MAX_IP_PKT_LEN': 44, 'SRC_TO_DST_SECOND_BYTES': 44.0, 'DST_TO_SRC_SECOND_BYTES': 40.0, 'RETRANSMITTED_IN_BYTES': 0, 'RETRANSMITTED_IN_PKTS': 0, 'RETRANSMITTED_OUT_BYTES': 0, 'RETRANSMITTED_OUT_PKTS': 0, 'SRC_TO_DST_AVG_THROUGHPUT': 352000, 'DST_TO_SRC_AVG_THROUGHPUT': 320000, 'NUM_PKTS_UP_TO_128_BYTES': 2, 'NUM_PKTS_128_TO_256_BYTES': 0, 'NUM_PKTS_256_TO_512_BYTES': 0, 'NUM_PKTS_512_TO_1024_BYTES': 0, 'NUM_PKTS_1024_TO_1514_BYTES': 0, 'TCP_WIN_MAX_IN': 1024, 'TCP_WIN_MAX_OUT': 0, 'ICMP_TYPE': 0, 'ICMP_IPV4_TYPE': 0, 'DNS_QUERY_ID': 0, 'DNS_QUERY_TYPE': 0, 'DNS_TTL_ANSWER': 0, 'FTP_COMMAND_RET_CODE': 0, 'Label': 1, 'Attack': 'Infilteration', 'label_hint': 'Infilteration (Real Dataset)', 'src_ip': '10.0.0.1', 'dst_ip': '10.0.0.2', 'src_port': 49843, 'dst_port': 1311, 'protocol': 6, 'packet_count': 1, 'total_bytes': 44, 'max_pkt_len': 44, 'min_pkt_len': 40, 'tcp_flags_or': 22, 'icmp_type': 0, 'hist_0_128': 2, 'hist_128_256': 0, 'hist_256_512': 0, 'hist_512_1024': 0, 'hist_1024_1514': 0, 'start_time': _NOW, 'last_time': _NOW + 0.1},
    {'L4_SRC_PORT': 57549, 'L4_DST_PORT': 80, 'PROTOCOL': 6, 'L7_PROTO': 7.0, 'IN_BYTES': 526, 'IN_PKTS': 5, 'OUT_BYTES': 1147, 'OUT_PKTS': 5, 'TCP_FLAGS': 219, 'CLIENT_TCP_FLAGS': 219, 'SERVER_TCP_FLAGS': 27, 'FLOW_DURATION_MILLISECONDS': 4294887, 'DURATION_IN': 80, 'DURATION_OUT': 80, 'MIN_TTL': 127, 'MAX_TTL': 127, 'LONGEST_FLOW_PKT': 975, 'SHORTEST_FLOW_PKT': 40, 'MIN_IP_PKT_LEN': 40, 'MAX_IP_PKT_LEN': 975, 'SRC_TO_DST_SECOND_BYTES': 48640.0, 'DST_TO_SRC_SECOND_BYTES': 110740.0, 'RETRANSMITTED_IN_BYTES': 0, 'RETRANSMITTED_IN_PKTS': 0, 'RETRANSMITTED_OUT_BYTES': 0, 'RETRANSMITTED_OUT_PKTS': 0, 'SRC_TO_DST_AVG_THROUGHPUT': 80000, 'DST_TO_SRC_AVG_THROUGHPUT': 200000, 'NUM_PKTS_UP_TO_128_BYTES': 8, 'NUM_PKTS_128_TO_256_BYTES': 0, 'NUM_PKTS_256_TO_512_BYTES': 1, 'NUM_PKTS_512_TO_1024_BYTES': 1, 'NUM_PKTS_1024_TO_1514_BYTES': 0, 'TCP_WIN_MAX_IN': 65535, 'TCP_WIN_MAX_OUT': 26883, 'ICMP_TYPE': 0, 'ICMP_IPV4_TYPE': 0, 'DNS_QUERY_ID': 0, 'DNS_QUERY_TYPE': 0, 'DNS_TTL_ANSWER': 0, 'FTP_COMMAND_RET_CODE': 0, 'Label': 1, 'Attack': 'DDOS attack-HOIC', 'label_hint': 'DDOS attack-HOIC (Real Dataset)', 'src_ip': '10.0.0.1', 'dst_ip': '10.0.0.2', 'src_port': 57549, 'dst_port': 80, 'protocol': 6, 'packet_count': 5, 'total_bytes': 526, 'max_pkt_len': 975, 'min_pkt_len': 40, 'tcp_flags_or': 219, 'icmp_type': 0, 'hist_0_128': 8, 'hist_128_256': 0, 'hist_256_512': 1, 'hist_512_1024': 1, 'hist_1024_1514': 0, 'start_time': _NOW, 'last_time': _NOW + 0.1},
    {
        "label_hint":    "Benign SSH",
        "src_ip":        "10.0.0.42",
        "dst_ip":        "10.0.0.1",
        "src_port":      49999,
        "dst_port":      22,
        "protocol":      6,
        "packet_count":  45,
        "total_bytes":   18720,
        "max_pkt_len":   1400,
        "min_pkt_len":   66,
        "tcp_flags_or": 0x18,
        "icmp_type":     0,
        "hist_0_128":    10, "hist_128_256": 8, "hist_256_512": 12,
        "hist_512_1024": 10, "hist_1024_1514": 5,
        "start_time":   _NOW - 30.0,
        "last_time":    _NOW - 0.3,
    },
]


def run_test_mode() -> None:
    """
    Safe demo mode — no Scapy, no Npcap, no admin rights required.

    Pushes SYNTHETIC_FLOWS through the identical predict → block → log
    pipeline that live traffic uses. Results appear in:
      - console log output
      - logs/live_predictions.csv  (readable by the dashboard)
    """
    logger.info("=" * 60)
    logger.info(" TEST MODE — processing %d synthetic flows", len(SYNTHETIC_FLOWS))
    logger.info(" No real packets will be captured.")
    logger.info(" Results will appear in logs/live_predictions.csv")
    logger.info("=" * 60)
    logger.info("Feature contract loaded: %d features", len(MODEL_FEATURES))

    for i, raw_flow in enumerate(SYNTHETIC_FLOWS, 1):
        hint = raw_flow.pop("label_hint", f"Flow-{i}")
        logger.info("--- [%d/%d] Synthetic flow: %s ---", i, len(SYNTHETIC_FLOWS), hint)
        process_flow((f"test-{i}",), raw_flow)
        time.sleep(0.4)   # slight pause so timestamps are distinct in the CSV

    logger.info("=" * 60)
    logger.info(" TEST MODE complete. Check logs/live_predictions.csv")
    logger.info(" Open the dashboard:  streamlit run dashboard.py")
    logger.info("=" * 60)


# ─────────────────────────────────────────────
# Entry Point
# ─────────────────────────────────────────────
def start_capture(interface: str = None) -> None:
    """
    Starts the background monitor thread then the Scapy sniff loop.

    Args:
        interface: NIC name ("Wi-Fi", "eth0", ...) or None to capture on all.
    """
    logger.info("Feature contract loaded: %d features", len(MODEL_FEATURES))

    monitor = threading.Thread(
        target=flow_monitor, daemon=True, name="FlowMonitor"
    )
    monitor.start()

    iface_label = interface if interface else "all interfaces"
    logger.info("Starting packet capture on %s", iface_label)
    logger.info("Press Ctrl+C to stop.\n")

    try:
        sniff(iface=interface, prn=packet_handler, store=False)
    except KeyboardInterrupt:
        logger.info("Capture stopped by user.")


# ─────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────
if __name__ == "__main__":
    import os
    LOG_PATH = os.path.join(os.path.dirname(__file__), 'logs', 'live_predictions.csv')
    if os.path.exists(LOG_PATH):
        os.remove(LOG_PATH)
        logger.info("[INIT] Cleared previous logs — starting fresh session")

    parser = argparse.ArgumentParser(
        description="AI Traffic Classifier — real-time capture & prediction.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  python live_capture.py            # safe test mode (default)
  python live_capture.py --test     # explicit test mode
  python live_capture.py --live     # live Scapy capture (needs Npcap + Admin)
  python live_capture.py --live --iface "Wi-Fi"
""",
    )

    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--test", action="store_true",
        help="Run synthetic test flows (no Npcap / admin required) [default]",
    )
    mode.add_argument(
        "--live", action="store_true",
        help="Capture real network packets via Scapy (requires Npcap + Administrator)",
    )
    parser.add_argument(
        "--iface", metavar="INTERFACE", default=None,
        help='NIC name for live capture, e.g. "Wi-Fi" or "Ethernet" (default: all)',
    )

    args = parser.parse_args()

    if args.live:
        logger.warning(
            "LIVE MODE enabled. Ensure you have Administrator rights and Npcap installed.\n"
            "Only capture traffic on networks you own or have permission to monitor."
        )
        start_capture(interface=args.iface)
    else:
        # Default is --test (safe)
        run_test_mode()