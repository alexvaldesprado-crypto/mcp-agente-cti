"""abuse.ch: ThreatFox (IOCs), URLhaus (URLs y hosts) y MalwareBazaar (muestras por hash).

Adaptado de `tools/abuse_ch.py` de mi-agente-cti. Las APIs exigen una Auth-Key gratuita
(`ABUSECH_AUTH_KEY`, https://auth.abuse.ch/). Todas las consultas son POST de solo lectura:
nunca se envían muestras ni URLs para análisis.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

import httpx

from mcp_agente_cti.cache import CacheDisco, Consulta, con_cache
from mcp_agente_cti.config import MALWAREBAZAAR_URL, THREATFOX_URL, URLHAUS_URL
from mcp_agente_cti.sources.http import ErrorFuente, LimitadorRitmo, consultar_json_post
from mcp_agente_cti.validators import IOCValidado

THREATFOX = "ThreatFox (abuse.ch)"
URLHAUS = "URLhaus (abuse.ch)"
MALWAREBAZAAR = "MalwareBazaar (abuse.ch)"
TTL_S = 6 * 3600
INTERVALO_S = 0.5
MAX_ITEMS = 15
_SIN_RESULTADO = ("no_result", "not_found", "hash_not_found")


def _estado_ok(raw: Any, fuente: str) -> bool:
    """True si hay datos; False si la consulta no tuvo resultados; ErrorFuente si falló."""
    if raw is None:
        return False
    if not isinstance(raw, dict):
        raise ErrorFuente(f"{fuente}: la respuesta no tiene el formato esperado")
    estado = str(raw.get("query_status", "")).lower()
    if estado == "ok":
        return True
    if any(s in estado for s in _SIN_RESULTADO):
        return False
    raise ErrorFuente(f"{fuente}: consulta rechazada ({estado[:60] or 'sin estado'})")


# --- Parsers -----------------------------------------------------------------------------


def parsear_threatfox(raw: Any) -> dict[str, Any] | None:
    if not _estado_ok(raw, THREATFOX) or not isinstance(raw.get("data"), list):
        return None
    iocs = []
    for i in raw["data"][:MAX_ITEMS]:
        if not isinstance(i, dict):
            continue
        iocs.append(
            {
                "ioc": i.get("ioc"),
                "tipo_ioc": i.get("ioc_type"),
                "tipo_amenaza": i.get("threat_type"),
                "malware": i.get("malware_printable") or i.get("malware"),
                "confianza": i.get("confidence_level"),
                "primera_vez": i.get("first_seen"),
                "ultima_vez": i.get("last_seen"),
                "etiquetas": i.get("tags") or [],
                "referencia": i.get("reference"),
                "url": f"https://threatfox.abuse.ch/ioc/{i['id']}/" if i.get("id") else None,
            }
        )
    return {"total": len(raw["data"]), "iocs": iocs}


def parsear_urlhaus(raw: Any, endpoint: str) -> dict[str, Any] | None:
    if not _estado_ok(raw, URLHAUS):
        return None
    if endpoint == "url":
        return {
            "url_maliciosa": raw.get("url"),
            "estado": raw.get("url_status"),
            "amenaza": raw.get("threat"),
            "primera_vez": raw.get("date_added"),
            "ultima_vez": raw.get("last_online"),
            "etiquetas": raw.get("tags") or [],
            "payloads": [
                {
                    "sha256": p.get("response_sha256"),
                    "tipo_archivo": p.get("file_type"),
                    "firma": p.get("signature"),
                }
                for p in (raw.get("payloads") or [])[:5]
                if isinstance(p, dict)
            ],
            "url": raw.get("urlhaus_reference"),
        }
    urls = [u for u in raw.get("urls") or [] if isinstance(u, dict)]
    return {
        "primera_vez": raw.get("firstseen"),
        "cantidad_urls": raw.get("url_count"),
        "urls": [
            {
                "url_maliciosa": u.get("url"),
                "estado": u.get("url_status"),
                "amenaza": u.get("threat"),
                "primera_vez": u.get("date_added"),
                "etiquetas": u.get("tags") or [],
            }
            for u in urls[:MAX_ITEMS]
        ],
        "etiquetas": sorted({t for u in urls for t in (u.get("tags") or []) if isinstance(t, str)}),
        "url": raw.get("urlhaus_reference"),
    }


def parsear_malwarebazaar(raw: Any) -> dict[str, Any] | None:
    if not _estado_ok(raw, MALWAREBAZAAR) or not isinstance(raw.get("data"), list):
        return None
    muestras = []
    for m in raw["data"][:MAX_ITEMS]:
        if not isinstance(m, dict):
            continue
        sha = m.get("sha256_hash")
        muestras.append(
            {
                "sha256": sha,
                "md5": m.get("md5_hash"),
                "sha1": m.get("sha1_hash"),
                "firma": m.get("signature"),
                "nombre_archivo": m.get("file_name"),
                "tipo_archivo": m.get("file_type"),
                "primera_vez": m.get("first_seen"),
                "ultima_vez": m.get("last_seen"),
                "pais_origen": m.get("origin_country"),
                "etiquetas": m.get("tags") or [],
                "yara": [
                    y.get("rule_name") for y in (m.get("yara_rules") or []) if isinstance(y, dict)
                ][:10],
                "url": f"https://bazaar.abuse.ch/sample/{sha}/" if sha else None,
            }
        )
    return {"total": len(raw["data"]), "muestras": muestras}


# --- Consultas ---------------------------------------------------------------------------


def url_publica(servicio: str, ioc: IOCValidado) -> str:
    """Página de búsqueda del IOC en la web del servicio (para `fuentes`)."""
    valor = quote(ioc.valor, safe="")
    if servicio == THREATFOX:
        return f"https://threatfox.abuse.ch/browse.php?search=ioc%3A{valor}"
    if servicio == URLHAUS:
        return f"https://urlhaus.abuse.ch/browse.php?search={valor}"
    return f"https://bazaar.abuse.ch/browse.php?search={valor}"


async def threatfox(
    cliente: httpx.AsyncClient,
    cache: CacheDisco,
    ioc: IOCValidado,
    *,
    api_key: str,
    limitador: LimitadorRitmo | None,
) -> Consulta:
    cuerpo = (
        {"query": "search_hash", "hash": ioc.valor}
        if ioc.tipo == "hash"
        else {"query": "search_ioc", "search_term": ioc.valor}
    )

    async def obtener() -> dict[str, Any] | None:
        raw = await consultar_json_post(
            cliente,
            THREATFOX_URL,
            fuente=THREATFOX,
            json_body=cuerpo,
            headers={"Auth-Key": api_key},
            limitador=limitador,
        )
        return parsear_threatfox(raw)

    return await con_cache(cache, "threatfox", f"{ioc.tipo}:{ioc.valor}", TTL_S, obtener)


async def urlhaus(
    cliente: httpx.AsyncClient,
    cache: CacheDisco,
    ioc: IOCValidado,
    *,
    api_key: str,
    limitador: LimitadorRitmo | None,
) -> Consulta:
    """URL → endpoint `url`; IP o dominio → endpoint `host`. No aplica a hashes."""
    endpoint, campo = ("url", "url") if ioc.tipo == "url" else ("host", "host")

    async def obtener() -> dict[str, Any] | None:
        raw = await consultar_json_post(
            cliente,
            f"{URLHAUS_URL}/{endpoint}/",
            fuente=URLHAUS,
            form={campo: ioc.valor},
            headers={"Auth-Key": api_key},
            limitador=limitador,
        )
        return parsear_urlhaus(raw, endpoint)

    return await con_cache(cache, "urlhaus", f"{ioc.tipo}:{ioc.valor}", TTL_S, obtener)


async def malwarebazaar(
    cliente: httpx.AsyncClient,
    cache: CacheDisco,
    ioc: IOCValidado,
    *,
    api_key: str,
    limitador: LimitadorRitmo | None,
) -> Consulta:
    """Solo para hashes."""

    async def obtener() -> dict[str, Any] | None:
        raw = await consultar_json_post(
            cliente,
            MALWAREBAZAAR_URL,
            fuente=MALWAREBAZAAR,
            form={"query": "get_info", "hash": ioc.valor},
            headers={"Auth-Key": api_key},
            limitador=limitador,
        )
        return parsear_malwarebazaar(raw)

    return await con_cache(cache, "malwarebazaar", ioc.valor, TTL_S, obtener)
