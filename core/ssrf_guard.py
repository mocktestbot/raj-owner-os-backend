# =========================================================================
# SSRF-SAFE OUTBOUND URL VALIDATOR & CIRCUIT BREAKER (core/ssrf_guard.py)
# Shared across all future connector blueprints (Sky, HP11, CF, Module 41)
# =========================================================================
import ipaddress
import socket
import time
from collections import defaultdict
from urllib.parse import urlparse


def _is_private_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_safe_https_url(raw_url: str, resolve_dns: bool = True):
    s = str(raw_url or "").strip()
    if not s or any(c in s for c in ("\r", "\n", "\x00")):
        return False, "Invalid or unsafe URL"
    try:
        u = urlparse(s)
    except Exception:
        return False, "Malformed URL"
    if u.scheme.lower() != "https":
        return False, "Only HTTPS URLs are allowed"
    host = (u.hostname or "").strip().lower()
    if not host or host in ("localhost", "0.0.0.0") or host.endswith(".local"):
        return False, f"Blocked host: {host}"
    try:
        if _is_private_ip(host):
            return False, f"Blocked private IP: {host}"
    except ValueError:
        pass
    if resolve_dns:
        try:
            for info in socket.getaddrinfo(host, u.port or 443, type=socket.SOCK_STREAM):
                if _is_private_ip(info[4][0]):
                    return False, f"DNS resolved to internal IP ({info[4][0]})"
        except Exception as e:
            return False, f"DNS error: {e}"
    return True, host


class CircuitBreaker:
    def __init__(self, threshold: int = 5, cooldown_sec: int = 60):
        self.threshold = threshold
        self.cooldown_sec = cooldown_sec
        self._st = defaultdict(lambda: {"fails": 0, "open_until": 0})

    def allow(self, key: str) -> bool:
        st = self._st[key]
        if st["open_until"] > time.time():
            return False
        if st["open_until"] and st["open_until"] <= time.time():
            st["fails"] = 0
            st["open_until"] = 0
        return True

    def ok(self, key: str):
        self._st[key] = {"fails": 0, "open_until": 0}

    def fail(self, key: str):
        st = self._st[key]
        st["fails"] += 1
        if st["fails"] >= self.threshold:
            st["open_until"] = time.time() + self.cooldown_sec

    def status(self, key: str) -> str:
        return "OPEN" if self._st[key]["open_until"] > time.time() else "CLOSED"


BREAKERS = CircuitBreaker()
