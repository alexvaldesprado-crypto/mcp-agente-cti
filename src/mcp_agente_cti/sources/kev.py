"""CISA Known Exploited Vulnerabilities: ¿el CVE tiene explotación activa confirmada?

Adaptado de `tools/cisa_kev.py` de mi-agente-cti. Se descarga el catálogo completo (unos
1,5 MB) y se guarda en caché ya indexado por CVE, durante 24 h.
"""

from __future__ import annotations

from typing import Any

import httpx

from mcp_agente_cti.cache import CacheDisco, Consulta, con_cache
from mcp_agente_cti.config import KEV_URL
from mcp_agente_cti.sources.http import ErrorFuente, obtener_json

NOMBRE = "CISA KEV"
TTL_S = 24 * 3600
MAX_BYTES = 20 * 1024 * 1024
URL_CATALOGO = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"


def url_publica(cve_id: str) -> str:
    return f"{URL_CATALOGO}?search_api_fulltext={cve_id}"


def indexar(feed: Any) -> dict[str, Any]:
    """Reduce el feed a {versión, publicado, entradas por CVE} con los campos útiles."""
    if not isinstance(feed, dict) or not isinstance(feed.get("vulnerabilities"), list):
        raise ErrorFuente(f"{NOMBRE}: el catálogo no tiene el formato esperado")
    entradas: dict[str, dict[str, Any]] = {}
    for v in feed["vulnerabilities"]:
        if not isinstance(v, dict) or not isinstance(v.get("cveID"), str):
            continue
        entradas[v["cveID"].upper()] = {
            "nombre": v.get("vulnerabilityName"),
            "fecha_agregado": v.get("dateAdded"),
            "fecha_limite": v.get("dueDate"),
            "accion_requerida": v.get("requiredAction"),
            "ransomware_conocido": v.get("knownRansomwareCampaignUse"),
            "descripcion": v.get("shortDescription"),
        }
    return {
        "catalogo_version": feed.get("catalogVersion"),
        "publicado": feed.get("dateReleased"),
        "entradas": entradas,
    }


def estado(catalogo: dict[str, Any], cve_id: str) -> dict[str, Any]:
    """Estado KEV de un CVE: `incluido` y, si lo está, sus datos."""
    entrada = catalogo["entradas"].get(cve_id)
    base = {"incluido": entrada is not None, "catalogo_version": catalogo.get("catalogo_version")}
    return {**base, **entrada} if entrada else base


async def catalogo(cliente: httpx.AsyncClient, cache: CacheDisco) -> Consulta:
    """Catálogo KEV indexado (de la caché si tiene menos de 24 h)."""

    async def obtener() -> dict[str, Any]:
        feed = await obtener_json(cliente, KEV_URL, fuente=NOMBRE, max_bytes=MAX_BYTES)
        if feed is None:
            raise ErrorFuente(f"{NOMBRE}: el catálogo no está disponible (HTTP 404)")
        return indexar(feed)

    return await con_cache(cache, "kev", "catalogo", TTL_S, obtener)
