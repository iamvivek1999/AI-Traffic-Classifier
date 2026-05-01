"""
block_ip.py
-----------
IPS (Intrusion Prevention System) component for AI Traffic Classifier.

Blocks malicious source IPs at the OS firewall level.
  - Windows : netsh advfirewall firewall rules

Usage
-----
    from src.block_ip import IPBlocker
    blocker = IPBlocker()
    blocker.block("1.2.3.4", reason="Malicious", duration_minutes=60)
    blocker.unblock("1.2.3.4")
    print(blocker.is_blocked("1.2.3.4"))
"""

import platform
import subprocess
import time
from threading import Lock

# ─────────────────────────────────────────────────────────────────────────────
# Constants
# ─────────────────────────────────────────────────────────────────────────────

RULE_NAME_PREFIX = "AI_TC_BLOCK_"   # Windows firewall rule name prefix

# IPs that should never be blocked (loopback, gateway defaults)
WHITELIST = {"127.0.0.1", "::1", "0.0.0.0"}

# Set dry_run=True to print commands without executing (safe for demo)
DRY_RUN = False


# ─────────────────────────────────────────────────────────────────────────────
# OS detection
# ─────────────────────────────────────────────────────────────────────────────

def _is_windows() -> bool:
    return platform.system().lower() == "windows"


# ─────────────────────────────────────────────────────────────────────────────
# Low-level firewall commands
# ─────────────────────────────────────────────────────────────────────────────

def _run(cmd: list[str]) -> tuple[bool, str]:
    """Execute *cmd* as a subprocess. Returns (success, output)."""
    if DRY_RUN:
        print(f"  [DRY-RUN] {' '.join(cmd)}")
        return True, ""
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=10
        )
        return result.returncode == 0, result.stdout + result.stderr
    except FileNotFoundError as e:
        return False, str(e)
    except subprocess.TimeoutExpired:
        return False, "Command timed out"


def _block_windows(ip: str) -> tuple[bool, str]:
    rule  = f"{RULE_NAME_PREFIX}{ip.replace(':', '_')}"
    cmd   = [
        "netsh", "advfirewall", "firewall", "add", "rule",
        f"name={rule}", "dir=in", "action=block",
        f"remoteip={ip}", "enable=yes",
    ]
    ok, out = _run(cmd)
    # Also block outbound
    cmd_out = [
        "netsh", "advfirewall", "firewall", "add", "rule",
        f"name={rule}_OUT", "dir=out", "action=block",
        f"remoteip={ip}", "enable=yes",
    ]
    _run(cmd_out)
    return ok, out


def _unblock_windows(ip: str) -> tuple[bool, str]:
    rule = f"{RULE_NAME_PREFIX}{ip.replace(':', '_')}"
    ok1, o1 = _run(["netsh", "advfirewall", "firewall", "delete", "rule",
                     f"name={rule}"])
    ok2, o2 = _run(["netsh", "advfirewall", "firewall", "delete", "rule",
                     f"name={rule}_OUT"])
    return ok1 or ok2, o1 + o2


# ─────────────────────────────────────────────────────────────────────────────
# IPBlocker
# ─────────────────────────────────────────────────────────────────────────────

class IPBlocker:
    """
    Thread-safe IP blocker with in-memory tracking.

    Parameters
    ----------
    dry_run : bool
        If True, print firewall commands without executing them.
    """

    def __init__(self, dry_run: bool = DRY_RUN):
        global DRY_RUN
        DRY_RUN = dry_run

        self._blocked: dict[str, dict] = {}   # ip → {reason, blocked_at, expires_at}
        self._lock = Lock()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def block(self, ip: str, reason: str = "", duration_minutes: float = None) -> bool:
        """
        Block *ip* at the OS firewall.

        Parameters
        ----------
        ip : str
            IPv4 or IPv6 address to block.
        reason : str
            Human-readable explanation.
        duration_minutes : float, optional
            If given, the block expires after this many minutes.
            None means permanent (until manually unblocked).

        Returns
        -------
        bool  True if the block was applied successfully.
        """
        if not self._is_valid_ip(ip):
            print(f"[Blocker] Skipping invalid IP: {ip}")
            return False
        if ip in WHITELIST:
            print(f"[Blocker] Skipping whitelisted IP: {ip}")
            return False

        with self._lock:
            if ip in self._blocked:
                return True   # already blocked

            expires_at = None
            if duration_minutes is not None:
                expires_at = time.time() + duration_minutes * 60

            ok, msg = _block_windows(ip)

            if ok or DRY_RUN:
                entry = {
                    "ip_address": ip,
                    "reason":     reason,
                    "blocked_at": time.time(),
                    "expires_at": expires_at,
                }
                self._blocked[ip] = entry

                dur_str = f"{duration_minutes:.0f}m" if duration_minutes else "permanent"
                print(f"[Blocker] BLOCKED {ip} | reason={reason} | duration={dur_str}")
                return True
            else:
                print(f"[Blocker] Failed to block {ip}: {msg.strip()}")
                return False

    def unblock(self, ip: str) -> bool:
        """Remove a firewall rule for *ip*."""
        with self._lock:
            if ip not in self._blocked:
                return False

            ok, _ = _unblock_windows(ip)

            del self._blocked[ip]
            print(f"[Blocker] UNBLOCKED {ip}")
            return True

    def is_blocked(self, ip: str) -> bool:
        with self._lock:
            if ip not in self._blocked:
                return False
            entry = self._blocked[ip]
            expires = entry.get("expires_at")
            if expires and time.time() > expires:
                # Auto-expire
                self._blocked.pop(ip, None)
                return False
            return True

    def get_blocked_list(self) -> list[dict]:
        with self._lock:
            return list(self._blocked.values())

    def purge_expired(self):
        """Remove all expired entries from memory (and OS if needed)."""
        now = time.time()
        with self._lock:
            expired = [
                ip for ip, e in self._blocked.items()
                if e.get("expires_at") and now > e["expires_at"]
            ]
        for ip in expired:
            self.unblock(ip)
        if expired:
            print(f"[Blocker] Purged {len(expired)} expired block(s)")

    def _is_valid_ip(self, ip: str) -> bool:
        """Simple IP validation."""
        parts = ip.split('.')
        if len(parts) != 4:
            return False
        for p in parts:
            if not p.isdigit() or not 0 <= int(p) <= 255:
                return False
        return True


# ─────────────────────────────────────────────────────────────────────────────
# Singleton
# ─────────────────────────────────────────────────────────────────────────────
_blocker_instance: IPBlocker | None = None

def get_blocker(dry_run: bool = True) -> IPBlocker:
    global _blocker_instance
    if _blocker_instance is None:
        _blocker_instance = IPBlocker(dry_run=dry_run)
    return _blocker_instance