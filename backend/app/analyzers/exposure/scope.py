"""Authorization scope and report coverage for exposure imports (ADR-045).

An imported report may only create findings for hosts inside the asset's recorded authorization scope.
The scope is the free-text `Asset.authorization_scope`; we read IPv4/IPv6 addresses, CIDR networks and
hostnames (optionally `*.example.com`) out of it. Anything else in the text is ignored.

Coverage answers "did this report look at host H (and port P)?". For nmap reports it also records, per host, the
ports the scan saw closed: only a port reported closed counts, because filtered / no response can be a firewall, a
dropped probe or a host that is offline. A vendor list that no longer lists an item never proves a fix (the item
becomes "pending"). Absence outside coverage proves nothing.
"""

import ipaddress
import re

# ASCII runs only: Chinese text, full-width punctuation and spaces all act as separators.
_TOKEN = re.compile(r"[A-Za-z0-9*][A-Za-z0-9.*:/\-]*")
_HOST = re.compile(r"^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")


class Scope:
    def __init__(self, text: str):
        self.networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self.hosts: set[str] = set()
        self.wildcards: set[str] = set()
        for raw in _TOKEN.findall(text or ""):
            tok = raw.rstrip(".:").lower()
            try:
                self.networks.append(ipaddress.ip_network(tok, strict=False))
                continue
            except ValueError:
                pass
            if _HOST.match(tok):
                if tok.startswith("*."):
                    self.wildcards.add(tok[1:])  # ".example.com"
                else:
                    self.hosts.add(tok)

    @property
    def empty(self) -> bool:
        return not (self.networks or self.hosts or self.wildcards)

    def contains(self, host: str) -> bool:
        h = (host or "").strip().strip("[]").lower()
        if not h:
            return False
        try:
            ip = ipaddress.ip_address(h)
            return any(ip.version == n.version and ip in n for n in self.networks)
        except ValueError:
            pass
        return h in self.hosts or any(h.endswith(w) for w in self.wildcards)

    def describe(self) -> str:
        parts = [str(n) for n in self.networks] + sorted(self.hosts) + sorted("*" + w for w in self.wildcards)
        return "、".join(parts)


def location_of(host: str, port: str = "") -> str:
    """Canonical evidence location: host, [ipv6], optionally :port/proto."""
    h = host.strip().strip("[]").lower()
    if ":" in h:
        h = f"[{h}]"
    return f"{h}:{port}" if port else h


def split_location(location: str) -> tuple[str, str]:
    if location.startswith("["):
        host, _, rest = location[1:].partition("]")
        return host, rest.lstrip(":")
    host, _, port = location.partition(":")
    return host, port


def parse_port_ranges(spec: str) -> list[tuple[int, int]]:
    out = []
    for part in (spec or "").split(","):
        part = part.strip()
        if not part:
            continue
        lo, _, hi = part.partition("-")
        try:
            a, b = int(lo), int(hi or lo)
        except ValueError:
            continue
        out.append((min(a, b), max(a, b)))
    return out


def _host_listed(coverage: dict, host: str) -> bool:
    # hosts are stored as locations ("[2001:db8::1]" for IPv6); compare bare addresses on both sides
    return host in {split_location(h)[0] for h in coverage.get("hosts") or []}


def closed_port_observed(coverage: dict | None, location: str) -> bool:
    """nmap only (V3.1 IR-01): True when THIS report saw the port at `location` refuse a connection ("closed").

    Requires the report's own per-host closed-port record. Host coverage, an unlisted item, a tool name or a vendor
    list never count. filtered / no response / host offline prove nothing.
    """
    if not coverage or not isinstance(coverage.get("closed"), dict):
        return False
    host, port = split_location(location)
    if not _host_listed(coverage, host):
        return False
    num, _, proto = port.partition("/")
    if not num.isdigit():
        return False
    n = int(num)
    return any(lo <= n <= hi for lo, hi in (coverage["closed"].get(host) or {}).get(proto or "tcp", []))


def host_covered(coverage: dict | None, location: str) -> bool:
    """Vendor lists: True when the report declares it examined this host (and port, if it restricts ports).

    Only ever used to move an item to "pending" (a person confirms); never to mark anything fixed.
    """
    if not coverage:
        return False
    host, port = split_location(location)
    if not _host_listed(coverage, host):
        return False
    ports = coverage.get("ports")
    if ports is None or not port:
        return True  # report does not restrict ports (e.g. a vendor list covering whole hosts)
    num, _, proto = port.partition("/")
    try:
        n = int(num)
    except ValueError:
        return False
    return any(lo <= n <= hi for lo, hi in ports.get(proto or "tcp", []))


def covered(coverage: dict | None, location: str) -> bool:
    """The report's own semantics: nmap reports (with a closed record) prove only closed ports; lists cover hosts."""
    if coverage and "closed" in coverage:
        return closed_port_observed(coverage, location)
    return host_covered(coverage, location)
