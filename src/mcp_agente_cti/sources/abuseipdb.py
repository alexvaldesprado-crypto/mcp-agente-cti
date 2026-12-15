"""AbuseIPDB API v2: reputación de direcciones IP según reportes de la comunidad.

Escrito desde cero (no existía en mi-agente-cti). Requiere `ABUSEIPDB_API_KEY` (plan gratuito:
1.000 consultas diarias de `check`). No se pide el modo `verbose`: los comentarios de los
reportes son texto libre de terceros y no aportan lo suficiente para justificar el riesgo.
"""

from __future__ import annotations

from typing import Any

import httpx

from mcp_agente_cti.cache import CacheDisco, Consulta, con_cache
from mcp_agente_cti.config import ABUSEIPDB_URL
from mcp_agente_cti.sources.http import ErrorFuente, LimitadorRitmo, obtener_json
from mcp_agente_cti.validators import IOCValidado

NOMBRE = "AbuseIPDB"
TTL_S = 6 * 3600
INTERVALO_S = 1.0
DIAS_MAXIMOS = 90


def url_publica(ip: str) -> str:
    return f"https://www.abuseipdb.com/check/{ip}"


def parsear(raw: Any) -> dict[str, Any] | None:
    if raw is None:
        return None
    if not isinstance(raw, dict) or not isinstance(raw.get("data"), dict):
        raise ErrorFuente(f"{NOMBRE}: la respuesta no tiene el formato esperado")
    d = raw["data"]
    salida = {
        "puntaje_abuso": d.get("abuseConfidenceScore"),
        "total_reportes": d.get("totalReports"),
        "usuarios_distintos": d.get("numDistinctUsers"),
        "ultimo_reporte": d.get("lastReportedAt"),
        "pais": d.get("countryCode"),
        "isp": d.get("isp"),
        "dominio": d.get("domain"),
        "tipo_uso": d.get("usageType"),
        "es_tor": d.get("isTor"),
        "en_lista_blanca": d.get("isWhitelisted"),
        "dias_considerados": DIAS_MAXIMOS,
    }
    return {k: v for k, v in salida.items() if v not in (None, "")}


async def consultar(
    cliente: httpx.AsyncClient,
    cache: CacheDisco,
    ioc: IOCValidado,
    *,
    api_key: str,
    limitador: LimitadorRitmo | None,
) -> Consulta:
    """Reputación de una IP ya validada (pública)."""

    async def obtener() -> dict[str, Any] | None:
        raw = await obtener_json(
            cliente,
            ABUSEIPDB_URL,
            fuente=NOMBRE,
            params={"ipAddress": ioc.valor, "maxAgeInDays": str(DIAS_MAXIMOS)},
            headers={"Key": api_key},
            limitador=limitador,
        )
        return parsear(raw)

    return await con_cache(cache, "abuseipdb", ioc.valor, TTL_S, obtener)
