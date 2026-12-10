"""Target/URL syntax parsing, default-deny scope enforcement, DNS pinning, and port checks."""

from __future__ import annotations

import ipaddress
import re
import socket
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit

from mcp_server.core.errors import ErrorCode, InvalidTarget, PolicyDenied, ScopeDenied
from mcp_server.core.models import ScopeConfig

IPAddr = IPv4Address | IPv6Address
IPNet = IPv4Network | IPv6Network
ResolverFn = Callable[[str], set[IPAddr]]

MAX_HOST_LENGTH = 255
MAX_HOSTNAME_LENGTH = 253
MAX_URL_LENGTH = 2048
MAX_PORT_ITEMS = 100

HOSTNAME_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
PORT_ITEM_RE = re.compile(r"^(\d{1,5})(?:-(\d{1,5}))?$")
OCTET_RE = re.compile(r"^(0|[1-9]\d{0,2})$")
NUMERIC_OR_HEX_LABEL_RE = re.compile(r"^(\d+|0[xX][0-9a-fA-F]+)$")

# ARTEX sandbox/never.go parity: non-routable / metadata / unspecified ranges
# that must never be reachable even via CIDR rules, NAT64, or 6to4 tunneling.
_NEVER_ALLOW_NETS: tuple[IPNet, ...] = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "0.0.0.0/8",
        "169.254.0.0/16",
        "168.63.129.16/32",
        "100.100.100.200/32",
        "::/128",
        "fe80::/10",
        "fd00:ec2::254/128",
        "fd20:ce::254/128",
    )
)
_RESTRICTED_SPECIAL_NETS: tuple[IPNet, ...] = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "100.64.0.0/10",
        "198.18.0.0/15",
        "192.0.0.0/24",
        "240.0.0.0/4",
    )
)
_NAT64_NETS: tuple[IPv6Network, ...] = (
    ipaddress.IPv6Network("64:ff9b::/96"),
    ipaddress.IPv6Network("64:ff9b:1::/48"),
)
_SIXTO4_NET = ipaddress.IPv6Network("2002::/16")


def _embedded_ipv4(ip: IPAddr) -> IPv4Address | None:
    """Extract embedded IPv4 from NAT64 (64:ff9b::/96, 64:ff9b:1::/48) or 6to4 (2002::/16)."""
    if not isinstance(ip, IPv6Address):
        return None
    if any(ip in net for net in _NAT64_NETS):
        return IPv4Address(ip.packed[12:16])
    if ip in _SIXTO4_NET:
        return IPv4Address(ip.packed[2:6])
    return None


@dataclass(frozen=True)
class ParsedTarget:
    """Syntax-validated target, CIDR, or HTTP(S) URL."""

    raw: str
    kind: Literal["ip", "cidr", "hostname", "url"]
    normalized: str
    host: str
    port: int | None = None
    is_ip: bool = False
    is_cidr: bool = False
    network: IPNet | None = None


@dataclass(frozen=True)
class ScopeDecision:
    """Result of checking a ParsedTarget against ScopeConfig (MASTER 5.14)."""

    normalized: str
    host: str
    port: int | None
    ips: list[IPAddr]
    is_ip: bool


def _has_unsafe_chars(value: str) -> bool:
    return any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _unmap_ip(ip: IPAddr) -> IPAddr:
    if isinstance(ip, IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _canonical_ip_str(ip_obj: IPAddr) -> str:
    if isinstance(ip_obj, IPv6Address) and ip_obj.ipv4_mapped is not None:
        return f"::ffff:{ip_obj.ipv4_mapped}"
    return str(ip_obj)


def _is_canonical_ipv4(value: str) -> bool:
    parts = value.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not OCTET_RE.match(part):
            return False
        if int(part) > 255:
            return False
    return True


def _looks_like_noncanonical_ip(host: str) -> bool:
    labels = host.split(".")
    if not labels:
        return True
    if labels[-1].isdigit():
        return True
    if len(labels) <= 4 and all(NUMERIC_OR_HEX_LABEL_RE.match(lbl) for lbl in labels):
        return True
    return False


def _parse_host_or_ip(raw_host: str) -> tuple[Literal["ip", "hostname"], str]:
    """Validate canonical IPv4, valid IPv6, or strict RFC hostname."""
    if not raw_host or len(raw_host) > MAX_HOST_LENGTH:
        raise InvalidTarget("Target host is empty or exceeds maximum length (255).")
    if not raw_host.isascii() or _has_unsafe_chars(raw_host):
        raise InvalidTarget("Target host contains non-ASCII, whitespace, or control characters.")
    if "\\" in raw_host or raw_host.startswith("-") or "@" in raw_host:
        raise InvalidTarget("Target host contains forbidden syntax.")

    if ":" in raw_host:
        try:
            ip_obj = ipaddress.ip_address(raw_host)
            return "ip", _canonical_ip_str(ip_obj)
        except ValueError as exc:
            raise InvalidTarget(f"Invalid IPv6 address or unexpected port: {raw_host!r}") from exc

    if _is_canonical_ipv4(raw_host):
        return "ip", _canonical_ip_str(IPv4Address(raw_host))

    lowered = raw_host.rstrip(".").lower()
    if not lowered or len(lowered) > MAX_HOSTNAME_LENGTH:
        raise InvalidTarget("Hostname is empty or exceeds 253 characters.")
    if _looks_like_noncanonical_ip(lowered):
        raise InvalidTarget(f"Non-canonical numeric host rejected: {raw_host!r}")

    labels = lowered.split(".")
    if any(not HOSTNAME_LABEL_RE.match(label) for label in labels):
        raise InvalidTarget(f"Invalid hostname label in target: {raw_host!r}")
    return "hostname", lowered


def parse_target(value: Any, allow_cidr: bool = False) -> ParsedTarget:
    """Parse and syntactically validate a bare IP, hostname, or optional CIDR."""
    if not isinstance(value, str):
        raise InvalidTarget("Target must be a string.")
    if not value or len(value) > MAX_HOST_LENGTH:
        raise InvalidTarget("Target is empty or exceeds 255 characters.")
    if not value.isascii() or _has_unsafe_chars(value):
        raise InvalidTarget("Target contains non-ASCII, whitespace, or control characters.")
    if "\\" in value or value.startswith("-") or "@" in value or "://" in value:
        raise InvalidTarget("Target contains forbidden characters or URL scheme.")

    if "/" in value:
        if not allow_cidr:
            raise InvalidTarget("CIDR or path is not allowed in target.")
        addr_part, prefix_part = value.split("/", 1)
        if not prefix_part.isdigit():
            raise InvalidTarget(f"Invalid CIDR prefix: {value!r}")
        if ":" in addr_part:
            try:
                net: IPNet = ipaddress.ip_network(value, strict=False)
            except ValueError as exc:
                raise InvalidTarget(f"Invalid IPv6 CIDR: {value!r}") from exc
        else:
            if not _is_canonical_ipv4(addr_part):
                raise InvalidTarget(f"Non-canonical IPv4 CIDR rejected: {value!r}")
            try:
                net = ipaddress.ip_network(value, strict=False)
            except ValueError as exc:
                raise InvalidTarget(f"Invalid IPv4 CIDR: {value!r}") from exc
        return ParsedTarget(
            raw=value,
            kind="cidr",
            normalized=str(net),
            host=str(net.network_address),
            port=None,
            is_ip=False,
            is_cidr=True,
            network=net,
        )

    host_kind, normalized_host = _parse_host_or_ip(value)
    return ParsedTarget(
        raw=value,
        kind=host_kind,
        normalized=normalized_host,
        host=normalized_host,
        port=None,
        is_ip=(host_kind == "ip"),
        is_cidr=False,
    )


def parse_url(value: Any) -> ParsedTarget:
    """Parse and syntactically validate an HTTP or HTTPS URL."""
    if not isinstance(value, str):
        raise InvalidTarget("URL must be a string.")
    if not value or len(value) > MAX_URL_LENGTH:
        raise InvalidTarget("URL is empty or exceeds 2048 characters.")
    if not value.isascii() or _has_unsafe_chars(value):
        raise InvalidTarget("URL contains non-ASCII, whitespace, or control characters.")
    if "\\" in value or value.startswith("-"):
        raise InvalidTarget("URL contains forbidden backslash or leading hyphen.")

    try:
        parts = urlsplit(value)
    except ValueError as exc:
        raise InvalidTarget("URL has malformed authority or IPv6 brackets.") from exc
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise InvalidTarget(f"Unsupported URL scheme: {parts.scheme!r}")
    if not parts.netloc:
        raise InvalidTarget("URL missing host in netloc.")
    if "@" in parts.netloc or parts.username is not None or parts.password is not None:
        raise InvalidTarget("Userinfo (@) is not permitted in URLs.")

    try:
        explicit_port = parts.port
    except ValueError as exc:
        raise InvalidTarget("URL contains invalid port.") from exc

    if explicit_port is not None and not (1 <= explicit_port <= 65535):
        raise InvalidTarget("URL port out of range (1..65535).")

    raw_host = parts.hostname
    if not raw_host:
        raise InvalidTarget("URL missing hostname.")
    if parts.netloc.endswith(":"):
        raise InvalidTarget("URL has empty trailing port colon.")

    host_kind, normalized_host = _parse_host_or_ip(raw_host)
    port = explicit_port if explicit_port is not None else (443 if scheme == "https" else 80)

    is_default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    host_in_netloc = f"[{normalized_host}]" if ":" in normalized_host else normalized_host
    normalized_netloc = host_in_netloc if is_default_port else f"{host_in_netloc}:{port}"
    normalized_url = urlunsplit((scheme, normalized_netloc, parts.path or "/", parts.query, ""))

    return ParsedTarget(
        raw=value,
        kind="url",
        normalized=normalized_url,
        host=normalized_host,
        port=port,
        is_ip=(host_kind == "ip"),
        is_cidr=False,
    )


def default_resolver(host: str, timeout_s: float = 5.0) -> set[IPAddr]:
    """Resolve hostname via socket.getaddrinfo in a daemon thread with timeout."""
    result: set[IPAddr] = set()
    done = threading.Event()

    def _lookup() -> None:
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            for info in infos:
                addr_str = str(info[4][0]).split("%", 1)[0]
                try:
                    result.add(ipaddress.ip_address(addr_str))
                except ValueError:
                    continue
        except OSError:
            pass
        finally:
            done.set()

    worker = threading.Thread(target=_lookup, daemon=True)
    worker.start()
    if not done.wait(timeout=timeout_s):
        return set()
    return result


def _split_scope_entries(entries: list[str]) -> tuple[set[str], list[str], list[IPNet]]:
    exact_hosts: set[str] = set()
    wildcard_suffixes: list[str] = []
    networks: list[IPNet] = []

    for entry in entries:
        if "/" in entry:
            net = ipaddress.ip_network(entry, strict=False)
            networks.append(net)
            continue
        try:
            ip_obj = _unmap_ip(ipaddress.ip_address(entry))
            networks.append(ipaddress.ip_network(ip_obj))
            continue
        except ValueError:
            pass

        normalized = entry.rstrip(".").lower()
        if normalized.startswith("*."):
            wildcard_suffixes.append(normalized[2:])
        else:
            exact_hosts.add(normalized)

    return exact_hosts, wildcard_suffixes, networks


def _host_matches(host: str, exact_hosts: set[str], wildcard_suffixes: list[str]) -> bool:
    if host in exact_hosts:
        return True
    for suffix in wildcard_suffixes:
        if host != suffix and host.endswith("." + suffix):
            return True
    return False


def _parse_port_ranges(specs: list[str]) -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []
    item_count = 0
    for spec in specs:
        for raw_item in spec.split(","):
            token = raw_item.strip()
            item_count += 1
            if not token or item_count > MAX_PORT_ITEMS:
                raise ScopeDenied(ErrorCode.PORT_DENIED, "Malformed or oversized port list.")
            match = PORT_ITEM_RE.match(token)
            if not match:
                raise ScopeDenied(ErrorCode.PORT_DENIED, "Malformed port specification.")
            start = int(match.group(1))
            end = int(match.group(2) or start)
            if start < 1 or end > 65535 or start > end:
                raise ScopeDenied(ErrorCode.PORT_DENIED, "Port value out of range (1..65535).")
            ranges.append((start, end))
    if not ranges:
        raise ScopeDenied(ErrorCode.PORT_DENIED, "Port list cannot be empty.")
    return ranges


def _normalize_port_ranges(ranges: list[tuple[int, int]]) -> str:
    unique_sorted = sorted(set(ranges), key=lambda pair: (pair[0], pair[1]))
    tokens = [f"{a}" if a == b else f"{a}-{b}" for a, b in unique_sorted]
    return ",".join(tokens)


class ScopeChecker:
    """Enforces MASTER 5.5 scope semantics using default-deny behavior."""

    def __init__(
        self,
        scope_cfg: ScopeConfig,
        resolver: ResolverFn = default_resolver,
    ) -> None:
        self.scope_cfg = scope_cfg
        self.resolver = resolver
        self._allow_hosts, self._allow_wildcards, self._allow_nets = _split_scope_entries(
            scope_cfg.allowed_targets
        )
        self._excl_hosts, self._excl_wildcards, self._excl_nets = _split_scope_entries(
            scope_cfg.excluded_targets
        )
        self._allowed_port_ranges: list[tuple[int, int]] | None = (
            _parse_port_ranges(scope_cfg.allowed_ports)
            if scope_cfg.allowed_ports is not None
            else None
        )

    def check(self, parsed: ParsedTarget) -> ScopeDecision:
        """Validate parsed target, CIDR, or URL against scope rules and DNS resolution."""
        if parsed.kind == "cidr":
            if parsed.network is None:
                raise InvalidTarget("Missing CIDR network.")
            self._check_cidr(parsed.network)
            return ScopeDecision(
                normalized=parsed.normalized,
                host=parsed.host,
                port=None,
                ips=[],
                is_ip=False,
            )

        if parsed.kind == "url" and parsed.port is not None:
            self.check_ports(str(parsed.port))

        if parsed.is_ip:
            ip_obj = _unmap_ip(ipaddress.ip_address(parsed.host))
            self._check_direct_ip(ip_obj)
            return ScopeDecision(
                normalized=parsed.normalized,
                host=parsed.host,
                port=parsed.port,
                ips=[ip_obj],
                is_ip=True,
            )

        host = parsed.host
        if _host_matches(host, self._excl_hosts, self._excl_wildcards):
            raise ScopeDenied(
                ErrorCode.SCOPE_DENIED,
                f"Target hostname '{host}' is excluded by scope.excluded_targets (out_of_scope).",
            )
        if not _host_matches(host, self._allow_hosts, self._allow_wildcards):
            raise ScopeDenied(
                ErrorCode.SCOPE_DENIED,
                f"Target hostname '{host}' is not in scope.allowed_targets (in_scope).",
            )

        raw_ips = self.resolver(host)
        if not raw_ips:
            raise ScopeDenied(
                ErrorCode.SCOPE_DENIED,
                f"Target hostname '{host}' could not be resolved via DNS.",
            )

        unmapped_ips = sorted(
            {_unmap_ip(ip) for ip in raw_ips},
            key=lambda ip: (ip.version, int(ip)),
        )
        for resolved_ip in unmapped_ips:
            self._check_resolved_ip(resolved_ip)

        return ScopeDecision(
            normalized=parsed.normalized,
            host=host,
            port=parsed.port,
            ips=unmapped_ips,
            is_ip=False,
        )

    def check_ports(self, port_list_str: str) -> str:
        """Validate and normalize a port_list string against scope.allowed_ports."""
        if not isinstance(port_list_str, str) or _has_unsafe_chars(port_list_str):
            raise ScopeDenied(ErrorCode.PORT_DENIED, "Invalid port list input.")
        requested = _parse_port_ranges([port_list_str])
        if self._allowed_port_ranges is not None:
            for req_start, req_end in requested:
                for port in range(req_start, req_end + 1):
                    if not any(lo <= port <= hi for lo, hi in self._allowed_port_ranges):
                        raise ScopeDenied(
                            ErrorCode.PORT_DENIED,
                            f"Port {port} falls outside scope.allowed_ports.",
                        )
        return _normalize_port_ranges(requested)

    def _ip_in_nets(self, ip: IPAddr, nets: Sequence[IPNet] | tuple[IPNet, ...]) -> bool:
        return any(ip.version == net.version and ip in net for net in nets)

    def _check_never_allowed(self, ip: IPAddr) -> None:
        if (
            self._ip_in_nets(ip, _NEVER_ALLOW_NETS)
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_unspecified
        ):
            raise ScopeDenied(
                ErrorCode.SCOPE_DENIED,
                f"Target/resolved IP '{ip}' falls in a permanently blocked range "
                "(metadata/link-local/unspecified/multicast).",
            )
        embedded = _embedded_ipv4(ip)
        if embedded is not None:
            if (
                self._ip_in_nets(embedded, _NEVER_ALLOW_NETS)
                or self._ip_in_nets(embedded, _RESTRICTED_SPECIAL_NETS)
                or embedded.is_link_local
                or embedded.is_multicast
                or embedded.is_unspecified
                or embedded.is_loopback
                or embedded.is_private
                or embedded.is_reserved
                or not embedded.is_global
            ):
                raise ScopeDenied(
                    ErrorCode.SCOPE_DENIED,
                    f"IPv6 transition address '{ip}' embeds non-public IPv4 '{embedded}'.",
                )

    def _check_direct_ip(self, ip: IPAddr) -> None:
        self._check_never_allowed(ip)
        embedded = _embedded_ipv4(ip)
        if embedded is not None and self._ip_in_nets(embedded, self._excl_nets):
            raise ScopeDenied(
                ErrorCode.SCOPE_DENIED,
                f"IPv6 transition address '{ip}' embeds excluded IPv4 '{embedded}'.",
            )
        if self._ip_in_nets(ip, self._excl_nets):
            raise ScopeDenied(
                ErrorCode.SCOPE_DENIED,
                f"Target IP '{ip}' is excluded by scope.excluded_targets (out_of_scope).",
            )
        if not self._ip_in_nets(ip, self._allow_nets):
            raise ScopeDenied(
                ErrorCode.SCOPE_DENIED,
                f"Target IP '{ip}' is not covered by scope.allowed_targets (in_scope).",
            )
        self._check_special_use_ip(ip, explicitly_allowed=True)

    def _check_resolved_ip(self, ip: IPAddr) -> None:
        self._check_never_allowed(ip)
        embedded = _embedded_ipv4(ip)
        if embedded is not None and self._ip_in_nets(embedded, self._excl_nets):
            raise ScopeDenied(
                ErrorCode.SCOPE_DENIED,
                f"Resolved IPv6 transition address '{ip}' embeds excluded IPv4 '{embedded}'.",
            )
        if self._ip_in_nets(ip, self._excl_nets):
            raise ScopeDenied(
                ErrorCode.SCOPE_DENIED,
                f"Resolved target IP '{ip}' is excluded by scope.excluded_targets (out_of_scope).",
            )
        explicitly_allowed = self._ip_in_nets(ip, self._allow_nets)
        if explicitly_allowed:
            if embedded is not None:
                self._check_special_use_ip(embedded, explicitly_allowed=self._ip_in_nets(embedded, self._allow_nets))
            return
        self._check_special_use_ip(ip, explicitly_allowed=False)

    def _check_special_use_ip(self, ip: IPAddr, *, explicitly_allowed: bool) -> None:
        self._check_never_allowed(ip)
        embedded = _embedded_ipv4(ip)
        if embedded is not None:
            self._check_special_use_ip(
                embedded,
                explicitly_allowed=explicitly_allowed and self._ip_in_nets(embedded, self._allow_nets),
            )
        if explicitly_allowed:
            return
        if ip.is_reserved or self._ip_in_nets(ip, _RESTRICTED_SPECIAL_NETS):
            raise ScopeDenied(
                ErrorCode.SCOPE_DENIED,
                f"Resolved IP '{ip}' falls in a restricted special-use range "
                "(CGNAT/benchmarking/reserved).",
            )
        if (ip.is_private or ip.is_loopback) and not self.scope_cfg.allow_private_ips:
            raise ScopeDenied(
                ErrorCode.SCOPE_DENIED,
                f"Resolved private/loopback IP '{ip}' is denied because "
                "scope allow_private_ips is false.",
            )

    def _check_cidr(self, target_net: IPNet) -> None:
        for never_net in _NEVER_ALLOW_NETS:
            if target_net.version == never_net.version and target_net.overlaps(never_net):
                raise ScopeDenied(
                    ErrorCode.SCOPE_DENIED,
                    "Target CIDR overlaps a permanently blocked special-use network.",
                )
        for excl_net in self._excl_nets:
            if target_net.version == excl_net.version and target_net.overlaps(excl_net):
                raise ScopeDenied(
                    ErrorCode.SCOPE_DENIED,
                    "Target CIDR overlaps an excluded network.",
                )
        covered = any(
            target_net.version == allow_net.version and target_net.subnet_of(allow_net)  # type: ignore[arg-type]
            for allow_net in self._allow_nets
        )
        if not covered:
            raise ScopeDenied(
                ErrorCode.SCOPE_DENIED,
                "Target CIDR is not a subnet of any allowed network.",
            )


def pin_ip(decision: ScopeDecision) -> str:
    """Return single validated IP string; refuse multi-IP DNS results."""
    if not decision.ips:
        raise ScopeDenied(ErrorCode.SCOPE_DENIED, "Target has no resolved IP to pin.")
    if len(decision.ips) > 1:
        raise PolicyDenied("host resolves to multiple IPs; pin_ip not possible")
    return str(decision.ips[0])
