"""NVD API 2.0: detalle de un CVE (descripción, CVSS, CWE, CPE y referencias).

Adaptado de `tools/nvd_cve.py` de mi-agente-cti. La clave (`NVD_API_KEY`) es opcional, viaja
solo en la cabecera `apiKey` y sube el límite de 5 a 50 peticiones cada 30 s.
"""

from __future__ import annotations

from typing import Any

import httpx

from mcp_agente_cti.cache import CacheDisco, Consulta, con_cache
from mcp_agente_cti.config import NVD_URL
from mcp_agente_cti.sources.http import LimitadorRitmo, obtener_json

NOMBRE = "NVD (NIST)"
TTL_S = 24 * 3600
MAX_BYTES = 10 * 1024 * 1024  # algunos CVE tienen miles de CPE
MAX_CPE = 25
MAX_REFERENCIAS = 30
#: Versiones CVSS de la más nueva a la más antigua.
_METRICAS = (
    ("cvssMetricV40", "4.0"),
    ("cvssMetricV31", "3.1"),
    ("cvssMetricV30", "3.0"),
    ("cvssMetricV2", "2.0"),
)


def intervalo_s(con_clave: bool) -> float:
    """Intervalo mínimo entre peticiones según el límite de NVD (con margen)."""
    return 0.7 if con_clave else 6.5


def url_publica(cve_id: str) -> str:
    """Página del CVE en NVD, para la trazabilidad (`fuentes`)."""
    return f"https://nvd.nist.gov/vuln/detail/{cve_id}"


def _descripcion(descripciones: list[dict[str, Any]]) -> str | None:
    por_idioma = {d.get("lang"): d.get("value") for d in descripciones}
    return por_idioma.get("en") or por_idioma.get("es")


def _cvss(metricas: dict[str, Any]) -> list[dict[str, Any]]:
    """Una métrica por versión, de la más nueva a la más antigua; prioriza la fuente Primary."""
    salida = []
    for clave, version in _METRICAS:
        entradas = sorted(metricas.get(clave) or [], key=lambda m: m.get("type") != "Primary")
        for m in entradas[:1]:
            datos = m.get("cvssData", {})
            salida.append(
                {
                    "version": version,
                    "puntaje": datos.get("baseScore"),
                    "severidad": datos.get("baseSeverity") or m.get("baseSeverity"),
                    "vector": datos.get("vectorString"),
                    "fuente": m.get("source"),
                }
            )
    return salida


def _cwe(debilidades: list[dict[str, Any]]) -> list[str]:
    return sorted(
        {
            str(d.get("value"))
            for w in debilidades
            for d in w.get("description", [])
            if str(d.get("value", "")).startswith("CWE-")
        }
    )


def _cpe(configuraciones: list[dict[str, Any]]) -> list[str]:
    """CPE vulnerables, sin duplicados y en orden de aparición, con el rango de versiones."""
    vistos: dict[str, None] = {}
    for conf in configuraciones:
        for nodo in conf.get("nodes", []):
            for match in nodo.get("cpeMatch", []):
                if not match.get("vulnerable") or not match.get("criteria"):
                    continue
                rango = [
                    f"{etiqueta} {match[clave]}"
                    for clave, etiqueta in (
                        ("versionStartIncluding", ">="),
                        ("versionStartExcluding", ">"),
                        ("versionEndIncluding", "<="),
                        ("versionEndExcluding", "<"),
                    )
                    if match.get(clave)
                ]
                texto = match["criteria"] + (f" ({', '.join(rango)})" if rango else "")
                vistos.setdefault(texto, None)
    return list(vistos)


def parsear(raw: Any) -> dict[str, Any] | None:
    """Reduce la respuesta de NVD a lo útil para el análisis. None si no trae el CVE."""
    if not isinstance(raw, dict):
        return None
    vulnerabilidades = raw.get("vulnerabilities") or []
    if not vulnerabilidades:
        return None
    cve = vulnerabilidades[0].get("cve", {})
    cvss = _cvss(cve.get("metrics", {}))
    cpe = _cpe(cve.get("configurations", []))
    referencias = cve.get("references", [])
    return {
        "cve_id": cve.get("id"),
        "estado_nvd": cve.get("vulnStatus"),
        "descripcion": _descripcion(cve.get("descriptions", [])),
        "publicado": (cve.get("published") or "")[:10] or None,
        "modificado": (cve.get("lastModified") or "")[:10] or None,
        "cvss": cvss[0] if cvss else None,
        "cvss_adicionales": cvss[1:],
        "cwe": _cwe(cve.get("weaknesses", [])),
        "productos_afectados": cpe[:MAX_CPE],
        "total_productos_afectados": len(cpe),
        "referencias": [
            {"url": r.get("url"), "tags": r.get("tags", [])}
            for r in referencias[:MAX_REFERENCIAS]
            if r.get("url")
        ],
        "total_referencias": len(referencias),
    }


async def consultar(
    cliente: httpx.AsyncClient,
    cache: CacheDisco,
    cve_id: str,
    *,
    api_key: str | None,
    limitador: LimitadorRitmo | None,
) -> Consulta:
    """Consulta un CVE ya validado. `datos` es None si NVD no lo tiene."""

    async def obtener() -> dict[str, Any] | None:
        raw = await obtener_json(
            cliente,
            NVD_URL,
            fuente=NOMBRE,
            params={"cveId": cve_id},
            headers={"apiKey": api_key} if api_key else None,
            limitador=limitador,
            max_bytes=MAX_BYTES,
        )
        return parsear(raw)

    return await con_cache(cache, "nvd", cve_id, TTL_S, obtener)
