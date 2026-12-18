"""Scope & authorization engine.

Every agent and every tool call is gated by this module (through the policy
engine). The LLM never decides what is in scope.

Matching rules
--------------
* ``example.com``      -> the apex and every subdomain
* ``*.example.com``    -> subdomains only (not the apex)
* ``203.0.113.0/24``   -> every address in the network (``/32`` for one host)
* exclusions always win over inclusions
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable, Optional
from urllib.parse import urlparse


class ScopeViolation(Exception):
    pass


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def normalize_domain(value: str, *, allow_wildcard: bool = False) -> str:
    value = value.strip().lower()

    if "://" in value:
        value = urlparse(value).hostname or ""

    value = value.rstrip(".")

    wildcard = False
    if value.startswith("*."):
        if not allow_wildcard:
            raise ScopeViolation("Invalid domain format")
        wildcard = True
        value = value[2:]

    if not value or "*" in value:
        raise ScopeViolation("Invalid domain format")

    if _is_ip(value):
        raise ScopeViolation("IP addresses require explicit IP scope")

    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScopeViolation("Invalid domain encoding") from exc

    if len(value) > 253:
        raise ScopeViolation("Domain is too long")

    labels = value.split(".")
    if len(labels) < 2:
        raise ScopeViolation("A fully qualified domain is required")

    for label in labels:
        if (
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not all(c.isalnum() or c in "-_" for c in label)
        ):
            raise ScopeViolation("Invalid domain label")

    return ("*." if wildcard else "") + value


def _match_domain(host: str, pattern: str) -> bool:
    if pattern.startswith("*."):
        return host.endswith("." + pattern[2:])
    return host == pattern or host.endswith("." + pattern)


# -- Backwards compatible helpers (Phase 1 API) -----------------------------

def is_in_scope(target: str, allowed_domains: list[str]) -> bool:
    target = normalize_domain(target)
    return any(_match_domain(target, normalize_domain(a, allow_wildcard=True))
               for a in allowed_domains)


def validate_scope(target: str, allowed_domains: list[str]) -> bool:
    if not allowed_domains:
        raise ScopeViolation("No authorized scope configured")
    if not is_in_scope(target, allowed_domains):
        raise ScopeViolation(f"Target {target} is outside authorized scope")
    return True


# -- Full scope object ------------------------------------------------------

@dataclass
class Scope:
    domains: list[str] = field(default_factory=list)
    networks: list[ipaddress._BaseNetwork] = field(default_factory=list)
    exclude_domains: list[str] = field(default_factory=list)
    exclude_networks: list[ipaddress._BaseNetwork] = field(default_factory=list)
    ports: Optional[frozenset[int]] = None
    expires_at: Optional[datetime] = None
    authorization_reference: str = ""

    @classmethod
    def build(
        cls,
        include: Iterable[str],
        exclude: Iterable[str] = (),
        ports: Optional[Iterable[int]] = None,
        expires_at: Optional[datetime] = None,
        authorization_reference: str = "",
    ) -> "Scope":
        s = cls(
            ports=frozenset(ports) if ports else None,
            expires_at=expires_at,
            authorization_reference=authorization_reference,
        )
        for entry in include:
            s._add(entry, s.domains, s.networks)
        for entry in exclude:
            s._add(entry, s.exclude_domains, s.exclude_networks)
        if not s.domains and not s.networks:
            raise ScopeViolation("No authorized scope configured")
        return s

    @staticmethod
    def _add(entry: str, domains: list, networks: list) -> None:
        entry = entry.strip()
        if not entry:
            return
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
            return
        except ValueError:
            pass
        domains.append(normalize_domain(entry, allow_wildcard=True))

    # -- checks -------------------------------------------------------------

    def _check_window(self) -> None:
        if self.expires_at and datetime.now(timezone.utc) > self.expires_at:
            raise ScopeViolation("Authorization window has expired")

    def contains_ip(self, ip: str | ipaddress._BaseAddress) -> bool:
        self._check_window()
        try:
            addr = ipaddress.ip_address(str(ip).strip("[]"))
        except ValueError:
            return False
        if any(addr in n for n in self.exclude_networks):
            return False
        return any(addr in n for n in self.networks)

    def contains_host(self, host: str) -> bool:
        self._check_window()
        host = host.strip().strip("[]").lower().rstrip(".")
        if _is_ip(host):
            return self.contains_ip(host)
        try:
            h = normalize_domain(host)
        except ScopeViolation:
            return False
        if any(_match_domain(h, p) for p in self.exclude_domains):
            return False
        return any(_match_domain(h, p) for p in self.domains)

    def contains_port(self, port: int) -> bool:
        return self.ports is None or port in self.ports

    def require_host(self, host: str) -> None:
        if not self.contains_host(host):
            raise ScopeViolation(f"Target {host} is outside authorized scope")

    def parse_url(self, url: str) -> tuple[str, int, str]:
        """Return (host, port, scheme) for an http(s) URL or raise."""
        p = urlparse(url)
        if p.scheme not in ("http", "https"):
            raise ScopeViolation("Only http/https URLs are permitted")
        if p.username or p.password:
            raise ScopeViolation("Credentials in URLs are not permitted")
        host = p.hostname
        if not host:
            raise ScopeViolation("URL has no host")
        port = p.port or (443 if p.scheme == "https" else 80)
        return host, port, p.scheme

    def require_url(self, url: str) -> tuple[str, int, str]:
        host, port, scheme = self.parse_url(url)
        self.require_host(host)
        if not self.contains_port(port):
            raise ScopeViolation(f"Port {port} is outside authorized scope")
        return host, port, scheme

    # -- helpers ------------------------------------------------------------

    @property
    def root_domains(self) -> list[str]:
        out = []
        for d in self.domains:
            out.append(d[2:] if d.startswith("*.") else d)
        return sorted(set(out))

    def describe(self) -> dict:
        return {
            "include_domains": self.domains,
            "include_networks": [str(n) for n in self.networks],
            "exclude_domains": self.exclude_domains,
            "exclude_networks": [str(n) for n in self.exclude_networks],
            "ports": sorted(self.ports) if self.ports else "any",
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "authorization_reference": self.authorization_reference,
        }
