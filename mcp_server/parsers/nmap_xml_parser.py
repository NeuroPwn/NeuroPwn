"""Safe Nmap XML (-oX -) output parser built exclusively on defusedxml."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from defusedxml import ElementTree as DefusedET
from defusedxml.common import DefusedXmlException, DTDForbidden

if TYPE_CHECKING:
    from mcp_server.parsers import ParseContext


class _NmapXMLParser(DefusedET.DefusedXMLParser):
    """DefusedXML parser allowing only Nmap's bare `<!DOCTYPE nmaprun>` declaration."""

    def __init__(self) -> None:
        super().__init__(forbid_dtd=True, forbid_entities=True, forbid_external=True)

    def defused_start_doctype_decl(
        self,
        name: str,
        sysid: str | None,
        pubid: str | None,
        has_internal_subset: bool,
    ) -> None:
        if name == "nmaprun" and sysid is None and pubid is None and not has_internal_subset:
            return
        raise DTDForbidden(name, sysid, pubid)


def _extract_address(host_elem: Any) -> str:
    for addr_elem in host_elem.findall("address"):
        addr_type = addr_elem.get("addrtype", "")
        if addr_type in {"ipv4", "ipv6"}:
            return addr_elem.get("addr", "")
    return ""


def _extract_hostnames(host_elem: Any) -> list[str]:
    names: list[str] = []
    for hn_elem in host_elem.findall("./hostnames/hostname"):
        name = hn_elem.get("name", "")
        if name:
            names.append(name)
    return names


def _extract_ports(host_elem: Any, status: str) -> list[dict[str, Any]]:
    from mcp_server.parsers import ParseError

    if status == "down":
        return []

    ports: list[dict[str, Any]] = []
    for port_elem in host_elem.findall("./ports/port"):
        state_elem = port_elem.find("state")
        state = state_elem.get("state", "") if state_elem is not None else ""
        if not state.startswith("open"):
            continue

        raw_portid = port_elem.get("portid", "")
        try:
            port_num = int(raw_portid)
        except ValueError as exc:
            raise ParseError(f"Invalid nmap portid value: {raw_portid!r}") from exc

        protocol = port_elem.get("protocol", "")
        svc_elem = port_elem.find("service")
        service = svc_elem.get("name", "") if svc_elem is not None else ""
        product = svc_elem.get("product", "") if svc_elem is not None else ""
        version = svc_elem.get("version", "") if svc_elem is not None else ""
        extrainfo = svc_elem.get("extrainfo", "") if svc_elem is not None else ""

        ports.append(
            {
                "port": port_num,
                "protocol": protocol,
                "state": state,
                "service": service,
                "product": product,
                "version": version,
                "extrainfo": extrainfo,
            }
        )
    return ports


def parse_nmap_xml(stdout: str, _stderr: str, _ctx: ParseContext) -> dict[str, Any]:
    """Parse `nmap -oX -` XML stdout into canonical hosts/ports/summary dict."""
    from mcp_server.parsers import ParseError

    raw = stdout.strip()
    if not raw:
        raise ParseError("Empty output where nmap XML was expected.")

    try:
        parser = _NmapXMLParser()
        parser.feed(raw.encode("utf-8"))
        root = parser.close()
    except DefusedXmlException as exc:
        raise ParseError(
            f"Blocked unsafe XML construct in nmap output: {type(exc).__name__}"
        ) from exc
    except DefusedET.ParseError as exc:
        raise ParseError(f"Malformed nmap XML output: {exc}") from exc

    if root.tag != "nmaprun":
        raise ParseError(f"Unexpected nmap XML root element <{root.tag}>; expected <nmaprun>.")

    hosts: list[dict[str, Any]] = []
    for host_elem in root.findall("host"):
        status_elem = host_elem.find("status")
        status = status_elem.get("state", "unknown") if status_elem is not None else "unknown"
        address = _extract_address(host_elem)
        hostnames = _extract_hostnames(host_elem)
        ports = _extract_ports(host_elem, status)
        hosts.append(
            {
                "address": address,
                "hostnames": hostnames,
                "status": status,
                "ports": ports,
            }
        )

    hosts_up = sum(1 for host in hosts if host["status"] == "up")
    open_ports = sum(len(host["ports"]) for host in hosts)
    return {
        "hosts": hosts,
        "summary": {
            "hosts_up": hosts_up,
            "open_ports": open_ports,
        },
    }
