"""Nmap parser facade (restores original ``mcp_server/parsers/nmap_parser.py``).

The active XXE-safe Nmap XML parser lives in :mod:`mcp_server.parsers.nmap_xml_parser`
and is registered in :data:`mcp_server.parsers.PARSERS` under ``"nmap_xml"``.
This module re-exports :func:`parse_nmap_xml` (and ``parse`` as an alias) for
code importing the original filename.
"""

from __future__ import annotations

from mcp_server.parsers.nmap_xml_parser import parse_nmap_xml

parse = parse_nmap_xml

__all__ = ["parse", "parse_nmap_xml"]
