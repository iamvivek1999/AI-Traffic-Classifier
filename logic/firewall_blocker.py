"""
firewall_blocker.py — Safe automatic IP blocking for AI Traffic Classifier.

Public API
----------
    block_ip(ip, reason=None)  -> str
        Returns one of:
            "blocked"          – rule added successfully
            "dry_run"          – DRY_RUN=True, command printed only
            "already_blocked"  – rule already exists, nothing done
            "skipped:<reason>" – IP is in the safety whitelist
            "error:<msg>"      – firewall command failed

    unblock_ip(ip)             -> bool
    is_blocked(ip)             -> bool

Switching DRY_RUN
-----------------
    Set the constant below to False, then run as Administrator:

        DRY_RUN = False

    With DRY_RUN = True (default), firewall commands are only printed —
    no actual rule is written. This is safe to run without admin rights.

Architecture
------------
    This module is a thin, opinionated facade over src.block_ip.IPBlocker.
    All safety checks live here; IPBlocker handles the raw netsh calls.
"""

import ipaddress
import logging
import socket
import subprocess
import sys
import os

# ── Import the lower-level IPBlocker ─────────────────────────────────────────
# Resolve the import regardless of CWD
_BASE = os.path.dirname(os.path.abspath(__file__))
if _BASE not in sys.path:
    sys.path.insert(0, _BASE)

from src.block_ip import IPBlocker

# ─────────────────────────────────────────────
# Configuration
# ─────────────────────────────────────────────

# ┌─────────────────────────────────────────────────────────────────┐
# │  DRY_RUN = True  →  SAFE MODE (default)                        │
# │      Firewall commands are printed but never executed.          │
# │      No admin rights required.                                  │
# │                                                                 │
# │  DRY_RUN = False →  LIVE MODE                                  │
# │      Firewall rules ARE written. Run as Administrator.          │
# └─────────────────────────────────────────────────────────────────┘
DRY_RUN = True

RULE_NAME_PREFIX = "AI-Traffic-Block-"   # matches requirement format

# Labels that are NOT malicious — all others trigger a block
BENIGN_LABELS = {"benign", "normal", "unknown", "0"}  # '0' = dataset Benign class

# ─────────────────────────────────────────────
# Logging
# ─────────────────────────────────────────────
logger = logging.getLogger("firewall_blocker")


# ─────────────────────────────────────────────
# Safety whitelist (built at import time)
# ─────────────────────────────────────────────

def _build_whitelist() -> set[str]:
    """
    Build the set of IPs that must NEVER be blocked:
      • Loopback (127.x.x.x / ::1)
      • Unspecified (0.0.0.0 / ::)
      • This machine's own IPs
      • Common private gateway candidates (x.x.x.1, x.x.x.254)
    """
    safe: set[str] = {
        "127.0.0.1", "0.0.0.0", "::1", "::",
        "localhost",
        "255.255.255.255",   # broadcast
    }

    # Add all of this machine's own unicast IPs
    try:
        hostname = socket.gethostname()
        infos = socket.getaddrinfo(hostname, None)
        for info in infos:
            ip_str = info[4][0]
            try:
                addr = ipaddress.ip_address(ip_str)
                if not addr.is_loopback:
                    safe.add(str(addr))
            except ValueError:
                pass
    except Exception:
        pass

    # Also protect common default-gateway candidates in RFC-1918 ranges
    for prefix in ("192.168.", "10.", "172.16.", "172.17.", "172.18.", "172.19.",
                   "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.",
                   "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31."):
        # .1 and .254 are overwhelmingly the gateway in consumer/enterprise nets
        # We can't know the exact gateway without platform calls, so we protect
        # these two common suffixes across all private prefixes.
        for suffix in (".1", ".254"):
            # Build a wildcard note — actual check is done via _is_likely_gateway()
            pass   # handled in _is_likely_gateway() below

    return safe


_STATIC_WHITELIST: set[str] = _build_whitelist()


def _is_likely_gateway(ip: str) -> bool:
    """Return True if the IP looks like a default gateway (.1 or .254 suffix)."""
    try:
        addr = ipaddress.IPv4Address(ip)
        last_octet = int(str(addr).rsplit(".", 1)[1])
        return last_octet in (1, 254)
    except (ValueError, AttributeError):
        return False


def _safety_check(ip: str) -> str | None:
    """
    Validate ip against all safety rules.

    Returns None if the IP is safe to block.
    Returns a skip-reason string if it must NOT be blocked.
    """
    if not ip or not isinstance(ip, str):
        return "empty_or_invalid_type"

    ip = ip.strip()

    # Must parse as a valid IP
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return f"invalid_ip:{ip!r}"

    # Multicast (224.0.0.0/4 for IPv4, ff00::/8 for IPv6)
    if addr.is_multicast:
        return "multicast"

    # Loopback
    if addr.is_loopback:
        return "loopback"

    # Unspecified (0.0.0.0 / ::)
    if addr.is_unspecified:
        return "unspecified"

    # Link-local (169.254.x.x, fe80::/10)
    if addr.is_link_local:
        return "link_local"

    # Static whitelist (own IPs, etc.)
    if ip in _STATIC_WHITELIST:
        return "whitelisted"

    # Likely gateway
    if _is_likely_gateway(ip):
        return "likely_gateway"

    return None   # safe to block


# ─────────────────────────────────────────────
# Duplicate check (via netsh query)
# ─────────────────────────────────────────────

def _rule_exists(ip: str) -> bool:
    """
    Check whether a firewall rule for *ip* already exists by querying netsh.
    Returns True even in DRY_RUN mode if the rule was previously applied.
    """
    rule_name = f"{RULE_NAME_PREFIX}{ip}"
    try:
        result = subprocess.run(
            ["netsh", "advfirewall", "firewall", "show", "rule", f"name={rule_name}"],
            capture_output=True, text=True, timeout=5
        )
        # netsh returns "No rules match" on stdout when not found
        return "No rules match" not in result.stdout and result.returncode == 0
    except Exception:
        # If netsh can't be queried, default to False (let IPBlocker handle it)
        return False


# ─────────────────────────────────────────────
# Singleton IPBlocker instance
# ─────────────────────────────────────────────
_blocker = IPBlocker(dry_run=DRY_RUN)


# ─────────────────────────────────────────────
# Public API
# ─────────────────────────────────────────────

def block_ip(ip: str, reason: str = None) -> str:
    """
    Safely block *ip* at the Windows firewall.

    Safety checks (in order):
      1. Empty / non-string input
      2. Invalid IP syntax
      3. Multicast / broadcast
      4. Loopback (127.x.x.x / ::1)
      5. Unspecified (0.0.0.0)
      6. Link-local (169.254.x.x)
      7. Own machine IPs
      8. Likely gateway (.1 / .254 in private ranges)
      9. Duplicate rule check

    Parameters
    ----------
    ip     : str   Source IP address to block.
    reason : str   Human-readable reason for logging.

    Returns
    -------
    str
        "blocked"          – rule added successfully
        "dry_run"          – DRY_RUN=True, would have been blocked
        "already_blocked"  – rule with same name already exists
        "skipped:<why>"    – safety check prevented the block
        "error:<msg>"      – netsh command failed
    """
    ip = (ip or "").strip()
    reason_str = reason or "AI classifier"

    # ── Safety checks ────────────────────────────────────────────────────────
    skip_reason = _safety_check(ip)
    if skip_reason:
        logger.warning(f"[SKIP] Not blocking {ip!r} — {skip_reason}")
        return f"skipped:{skip_reason}"

    # ── Duplicate prevention ─────────────────────────────────────────────────
    if _blocker.is_blocked(ip) or _rule_exists(ip):
        logger.info(f"[SKIP] {ip} is already blocked — skipping duplicate rule.")
        return "already_blocked"

    # ── Dry-run ──────────────────────────────────────────────────────────────
    if DRY_RUN:
        rule = f"{RULE_NAME_PREFIX}{ip}"
        logger.warning(
            f"[DRY-RUN] Would execute:\n"
            f"  netsh advfirewall firewall add rule "
            f"name=\"{rule}\" dir=in action=block remoteip={ip} enable=yes\n"
            f"  Reason: {reason_str}"
        )
        # Still register in-memory so duplicate checks work within the session
        _blocker.block(ip, reason=reason_str)
        return "dry_run"

    # ── Live block ───────────────────────────────────────────────────────────
    success = _blocker.block(ip, reason=reason_str)
    if success:
        logger.warning(f"[BLOCKED] {ip} — reason: {reason_str}")
        return "blocked"
    else:
        msg = f"netsh command failed for {ip}"
        logger.error(f"[ERROR] {msg}")
        return f"error:{msg}"


def unblock_ip(ip: str) -> bool:
    """Remove the firewall rule for *ip*. Returns True if successfully removed."""
    ok = _blocker.unblock(ip)
    if ok:
        logger.info(f"[UNBLOCKED] {ip}")
    return ok


def is_blocked(ip: str) -> bool:
    """Return True if *ip* is currently tracked as blocked in this session."""
    return _blocker.is_blocked(ip)


def get_blocked_list() -> list[dict]:
    """Return the list of all currently blocked IP entries."""
    return _blocker.get_blocked_list()


def is_malicious_label(label: str) -> bool:
    """
    Return True if *label* should trigger a block action.

    Safe labels (never trigger a block):  benign, normal, unknown, '0'
    Everything else is treated as malicious.
    """
    return str(label).strip().lower() not in BENIGN_LABELS
