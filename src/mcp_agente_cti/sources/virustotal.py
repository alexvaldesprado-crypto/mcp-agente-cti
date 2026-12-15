"""VirusTotal API v3: reputación de IP, dominio, URL o hash.

Adaptado de `tools/virustotal.py` de mi-agente-cti.

Solo lectura: se consultan reportes existentes con GET. Nunca se usa `POST /urls` ni
`POST /files`, porque eso haría que VirusTotal visite la URL o publique la muestra. Para las
URLs se usa su identificador (base64url sin relleno), así que la URL no se envía a analizar.
"""

from __future__ import annotations

import base64
from datetime import UTC, datetime
from typing import Any

import httpx

from mcp_agente_cti.cache import CacheDisco, Consulta, con_cache
from mcp_agente_cti.config import VT_URL
from mcp_agente_cti.sources.http import LimitadorRitmo, obtener_json
from mcp_agente_cti.validators import IOCValidado

NOMBRE = "VirusTotal"
TTL_S = 6 * 3600
INTERVALO_S = 15.0  # plan gratuito: 4 peticiones por minuto
MAX_MOTORES = 10
URL_GUI = "https://www.virustotal.com/gui"
#: Tipo de IOC → (colección de la API, sección de la GUI)
_RUTAS = {
    "ip": ("ip_addresses", "ip-address"),
    "dominio": ("domains", "domain"),
    "url": ("urls", "url"),
    "hash": ("files", "file"),
}


def id_url(url: str) -> str:
    """Identificador de una URL en VT: base64 urlsafe sin relleno."""
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def id_objeto(ioc: IOCValidado) -> str:
    return id_url(ioc.valor) if ioc.tipo == "url" else ioc.valor


def url_gui(ioc: IOCValidado, id_vt: str | None = None) -> str:
    """Página del reporte en la interfaz web de VT (para `fuentes`)."""
    return f"{URL_GUI}/{_RUTAS[ioc.tipo][1]}/{id_vt or id_objeto(ioc)}"


def _fecha(epoch: Any) -> str | None:
    try:
        return datetime.fromtimestamp(int(epoch), UTC).date().isoformat()
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def parsear(raw: Any) -> dict[str, Any] | None:
    """Resumen del reporte: detecciones, motores que detectan y metadatos según el tipo."""
    if not isinstance(raw, dict) or not isinstance(raw.get("data"), dict):
        return None
    datos = raw["data"]
    attrs = datos.get("attributes") or {}
    resultados = attrs.get("last_analysis_results") or {}
    detectan = [
        {"motor": nombre, "categoria": r.get("category"), "resultado": r.get("result")}
        for nombre, r in sorted(resultados.items())
        if isinstance(r, dict) and r.get("category") in ("malicious", "suspicious")
    ]
    stats = attrs.get("last_analysis_stats") or {}
    clasificacion = attrs.get("popular_threat_classification") or {}
    salida = {
        "id_vt": datos.get("id"),
        "detecciones": {
            "maliciosos": int(stats.get("malicious") or 0),
            "sospechosos": int(stats.get("suspicious") or 0),
            "inofensivos": int(stats.get("harmless") or 0),
            "no_detectados": int(stats.get("undetected") or 0),
        },
        "ultimo_analisis": _fecha(attrs.get("last_analysis_date")),
        "reputacion_comunidad": attrs.get("reputation"),
        "etiquetas": (attrs.get("tags") or [])[:15],
        "motores_que_detectan": detectan[:MAX_MOTORES],
        "total_motores_que_detectan": len(detectan),
        "clasificacion_sugerida": clasificacion.get("suggested_threat_label"),
        "familias": [
            n.get("value")
            for n in clasificacion.get("popular_threat_name") or []
            if isinstance(n, dict) and n.get("value")
        ][:5],
        # IP
        "asn": attrs.get("asn"),
        "propietario_as": attrs.get("as_owner"),
        "pais": attrs.get("country"),
        "red": attrs.get("network"),
        # Dominio
        "registrador": attrs.get("registrar"),
        "creacion_dominio": _fecha(attrs.get("creation_date")),
        # Archivo
        "nombre_significativo": attrs.get("meaningful_name"),
        "tipo_archivo": attrs.get("type_description"),
        "tamano": attrs.get("size"),
        "sha256": attrs.get("sha256"),
        "primera_vez": _fecha(attrs.get("first_submission_date")),
        "ultima_vez": _fecha(attrs.get("last_submission_date")),
        # URL
        "titulo_pagina": attrs.get("title"),
        "url_final": attrs.get("last_final_url"),
    }
    return {k: v for k, v in salida.items() if v not in (None, [], {}, "")}


async def consultar(
    cliente: httpx.AsyncClient,
    cache: CacheDisco,
    ioc: IOCValidado,
    *,
    api_key: str,
    limitador: LimitadorRitmo | None,
) -> Consulta:
    """Reporte existente del IOC ya validado. `datos` es None si VT no lo conoce."""
    coleccion = _RUTAS[ioc.tipo][0]

    async def obtener() -> dict[str, Any] | None:
        raw = await obtener_json(
            cliente,
            f"{VT_URL}/{coleccion}/{id_objeto(ioc)}",
            fuente=NOMBRE,
            headers={"x-apikey": api_key},
            limitador=limitador,
        )
        return parsear(raw)

    return await con_cache(cache, "virustotal", f"{ioc.tipo}:{ioc.valor}", TTL_S, obtener)
