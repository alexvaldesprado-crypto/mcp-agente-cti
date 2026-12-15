"""Servidor MCP local de Cyber Threat Intelligence (CVEs, IOCs, MITRE ATT&CK, informes PDF)."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("mcp-agente-cti")
except PackageNotFoundError:  # pragma: no cover - solo si se ejecuta sin instalar
    __version__ = "0.0.0"
