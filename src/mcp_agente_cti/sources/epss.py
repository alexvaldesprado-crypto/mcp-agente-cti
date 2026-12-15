"""FIRST EPSS: probabilidad estimada de explotación de un CVE en los próximos 30 días.

Adaptado de `tools/epss.py` de mi-agente-cti. API pública, sin clave.
"""

from __future__ import annotations

from typing import Any

import httpx

from mcp_agente_cti.cache import CacheDisco, Consulta, con_cache
from mcp_agente_cti.config import EPSS_URL
from mcp_agente_cti.sources.http import ErrorFuente, obtener_json

NOMBRE = "FIRST EPSS"
TTL_S = 24 * 3600
MAX_BYTES = 1024 * 1024


def url_publica(cve_id: str) -> str:
    return f"{EPSS_URL}?cve={cve_id}"


def _numero(valor: Any) -> float | None:
    try:
        return round(float(valor), 5)
    except (TypeError, ValueError):
        return None


def parsear(raw: Any, cve_id: str) -> dict[str, Any] | None:
    """Puntaje, percentil y fecha del CVE; None si EPSS no lo tiene."""
    if not isinstance(raw, dict) or not isinstance(raw.get("data"), list):
        raise ErrorFuente(f"{NOMBRE}: la respuesta no tiene el formato esperado")
    for d in raw["data"]:
        if isinstance(d, dict) and str(d.get("cve", "")).upper() == cve_id:
            return {
                "puntaje": _numero(d.get("epss")),
                "percentil": _numero(d.get("percentile")),
                "fecha": d.get("date"),
            }
    return None


async def consultar(cliente: httpx.AsyncClient, cache: CacheDisco, cve_id: str) -> Consulta:
    """EPSS de un CVE ya validado. `datos` es None si EPSS no tiene puntaje para él."""

    async def obtener() -> dict[str, Any] | None:
        raw = await obtener_json(
            cliente, EPSS_URL, fuente=NOMBRE, params={"cve": cve_id}, max_bytes=MAX_BYTES
        )
        return parsear(raw, cve_id) if raw is not None else None

    return await con_cache(cache, "epss", cve_id, TTL_S, obtener)
