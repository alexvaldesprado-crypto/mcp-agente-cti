"""MITRE ATT&CK Enterprise: grupos, técnicas, software, mitigaciones y detección.

Adaptado de `tools/mitre_attack.py` de mi-agente-cti. El bundle STIX 2.1 oficial pesa unos
55 MB: se descarga, se reduce a un índice compacto (pocos MB) que se guarda en la caché
durante 7 días y se mantiene en memoria. El bundle no se conserva.

Novedades respecto del proyecto anterior:
- ATT&CK v18+ ya no trae `x_mitre_detection` en las técnicas: la detección se modela con
  *detection strategies* (DET####, relación `detects`) que agrupan *analytics* (AN####).
- Se indexan los objetos revocados (`revoked-by`) para redirigir IDs antiguos.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from collections import defaultdict
from datetime import UTC, datetime
from typing import Any

import httpx

from mcp_agente_cti.cache import CacheDisco, Consulta
from mcp_agente_cti.config import ATTCK_URL
from mcp_agente_cti.sources.http import ErrorFuente, obtener_json

log = logging.getLogger(__name__)

NOMBRE = "MITRE ATT&CK Enterprise"
TTL_S = 7 * 24 * 3600
MAX_BYTES = 150 * 1024 * 1024
FORMATO_INDICE = 1
MAX_REFERENCIAS_INDICE = 50
MAX_FUENTES_LOG = 10

_RE_LINK_MD = re.compile(r"\[([^\]]+)\]\([^)]+\)")
_RE_CITA = re.compile(r"\s*\(Citation:[^)]*(?:\)|$)")
_RE_ID_GRUPO = re.compile(r"G\d{4}", re.IGNORECASE)
_RE_NORMALIZAR = re.compile(r"[\s\-_.]+")
_CLASES = {
    "intrusion-set": "grupo",
    "attack-pattern": "tecnica",
    "malware": "software",
    "tool": "software",
    "course-of-action": "mitigacion",
    "x-mitre-detection-strategy": "deteccion",
}


def limpiar(texto: str | None) -> str:
    """Quita enlaces markdown y citas `(Citation: …)` de un texto de ATT&CK."""
    return _RE_CITA.sub("", _RE_LINK_MD.sub(r"\1", texto or "")).strip()


def normalizar(texto: str) -> str:
    """Clave de búsqueda: minúsculas, sin espacios, guiones, puntos ni guiones bajos."""
    return _RE_NORMALIZAR.sub("", texto.lower())


def _ref_attack(obj: dict[str, Any]) -> tuple[str | None, str | None]:
    for ref in obj.get("external_references") or []:
        if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack":
            return ref.get("external_id"), ref.get("url")
    return None, None


def _vigente(obj: dict[str, Any]) -> bool:
    return not obj.get("revoked") and not obj.get("x_mitre_deprecated")


def _fecha(valor: Any) -> str | None:
    return str(valor)[:10] if valor else None


def _fuentes_log(analitica: dict[str, Any]) -> list[str]:
    salida: list[str] = []
    for ref in analitica.get("x_mitre_log_source_references") or []:
        if not isinstance(ref, dict) or not ref.get("name"):
            continue
        canal = ref.get("channel")
        texto = f"{ref['name']}: {canal}" if canal else str(ref["name"])
        if texto not in salida:
            salida.append(texto)
    return salida[:MAX_FUENTES_LOG]


def construir_indice(bundle: Any) -> dict[str, Any]:
    """Reduce el bundle STIX a un índice JSON compacto con los datos que usan las tools."""
    if not isinstance(bundle, dict) or not isinstance(bundle.get("objects"), list):
        raise ErrorFuente(f"{NOMBRE}: el bundle no tiene el formato STIX esperado")
    objetos = [o for o in bundle["objects"] if isinstance(o, dict) and o.get("id")]
    por_stix = {o["id"]: o for o in objetos}

    tacticas: dict[str, str] = {}
    version = None
    for o in objetos:
        if o.get("type") == "x-mitre-tactic":
            tacticas[str(o.get("x_mitre_shortname"))] = str(o.get("name"))
        elif o.get("type") == "x-mitre-collection":
            version = o.get("x_mitre_version")

    indice: dict[str, Any] = {
        "formato": FORMATO_INDICE,
        "version_attack": version,
        "construido": time.time(),
        "grupos": {},
        "tecnicas": {},
        "software": {},
        "mitigaciones": {},
        "detecciones": {},
        "revocados": {},
        "usa": defaultdict(list),
        "mitigado_por": defaultdict(list),
        "detectado_por": defaultdict(list),
        "subtecnica_de": {},
    }
    stix_a_id: dict[str, str] = {}

    for o in objetos:
        clase = _CLASES.get(str(o.get("type")))
        ext_id, url = _ref_attack(o)
        if not clase or not ext_id or not _vigente(o):
            continue
        stix_a_id[o["id"]] = ext_id
        base = {"id": ext_id, "nombre": o.get("name") or ext_id, "url": url}
        if clase == "grupo":
            nombre = base["nombre"]
            indice["grupos"][ext_id] = base | {
                "alias": [a for a in o.get("aliases") or [] if a != nombre],
                "descripcion": limpiar(o.get("description")),
                "modificado": _fecha(o.get("modified")),
                "referencias": [
                    {"fuente": r.get("source_name"), "url": r.get("url")}
                    for r in o.get("external_references") or []
                    if isinstance(r, dict)
                    and r.get("url")
                    and r.get("source_name") != "mitre-attack"
                ][:MAX_REFERENCIAS_INDICE],
                "total_referencias": sum(
                    1
                    for r in o.get("external_references") or []
                    if isinstance(r, dict) and r.get("source_name") != "mitre-attack"
                ),
            }
        elif clase == "tecnica":
            indice["tecnicas"][ext_id] = base | {
                "tacticas": [
                    tacticas.get(str(f.get("phase_name")), str(f.get("phase_name")))
                    for f in o.get("kill_chain_phases") or []
                    if isinstance(f, dict) and f.get("kill_chain_name") == "mitre-attack"
                ],
                "plataformas": o.get("x_mitre_platforms") or [],
                "descripcion": limpiar(o.get("description")),
                "modificado": _fecha(o.get("modified")),
                "es_subtecnica": bool(o.get("x_mitre_is_subtechnique")),
            }
        elif clase == "software":
            indice["software"][ext_id] = base | {"tipo": o.get("type")}
        elif clase == "mitigacion":
            indice["mitigaciones"][ext_id] = base
        elif clase == "deteccion":
            analiticas = []
            for ref in o.get("x_mitre_analytic_refs") or []:
                a = por_stix.get(ref)
                if not a or not _vigente(a):
                    continue
                a_id, _ = _ref_attack(a)
                analiticas.append(
                    {
                        "id": a_id or a.get("name"),
                        "plataformas": a.get("x_mitre_platforms") or [],
                        "descripcion": limpiar(a.get("description")),
                        "fuentes_log": _fuentes_log(a),
                    }
                )
            indice["detecciones"][ext_id] = base | {"analiticas": analiticas}

    for o in objetos:
        if o.get("type") != "relationship" or not _vigente(o):
            continue
        tipo = o.get("relationship_type")
        origen_stix, destino_stix = o.get("source_ref"), o.get("target_ref")
        if tipo == "revoked-by":
            viejo, _ = _ref_attack(por_stix.get(origen_stix, {}))
            nuevo = stix_a_id.get(str(destino_stix))
            if viejo and nuevo:
                indice["revocados"][viejo] = nuevo
            continue
        origen, destino = stix_a_id.get(str(origen_stix)), stix_a_id.get(str(destino_stix))
        if not origen or not destino:
            continue
        if tipo == "uses" and origen in indice["grupos"]:
            indice["usa"][origen].append(destino)
        elif tipo == "mitigates" and origen in indice["mitigaciones"]:
            indice["mitigado_por"][destino].append(origen)
        elif tipo == "detects" and origen in indice["detecciones"]:
            indice["detectado_por"][destino].append(origen)
        elif tipo == "subtechnique-of":
            indice["subtecnica_de"][origen] = destino

    # Subtécnicas con el nombre completo, como en la web: "Técnica: Subtécnica".
    for sub, padre in indice["subtecnica_de"].items():
        if sub in indice["tecnicas"] and padre in indice["tecnicas"]:
            nombre_padre = indice["tecnicas"][padre]["nombre"]
            indice["tecnicas"][sub]["nombre"] = (
                f"{nombre_padre}: {indice['tecnicas'][sub]['nombre']}"
            )

    for clave in ("usa", "mitigado_por", "detectado_por"):
        indice[clave] = {k: sorted(set(v)) for k, v in indice[clave].items()}
    if not indice["grupos"] or not indice["tecnicas"]:
        raise ErrorFuente(f"{NOMBRE}: el bundle no contiene grupos ni técnicas")
    return indice


def buscar_grupos(indice: dict[str, Any], consulta: str) -> tuple[list[dict[str, Any]], str]:
    """Busca grupos por ID (G####), nombre o alias.

    Devuelve (coincidencias, tipo) con tipo `id`, `exacta` o `parcial`. Primero se intenta
    la coincidencia exacta (sin distinguir mayúsculas, espacios ni guiones) y solo si no hay
    ninguna, la parcial (desde 3 caracteres).
    """
    grupos: dict[str, dict[str, Any]] = indice["grupos"]
    if _RE_ID_GRUPO.fullmatch(consulta):
        gid = consulta.upper()
        gid = indice["revocados"].get(gid, gid)
        return ([grupos[gid]] if gid in grupos else []), "id"
    q = normalizar(consulta)
    claves = {
        gid: [normalizar(g["nombre"]), *(normalizar(a) for a in g["alias"])]
        for gid, g in grupos.items()
    }
    exactas = [grupos[gid] for gid, ks in claves.items() if q in ks]
    if exactas or len(q) < 3:
        return sorted(exactas, key=lambda g: g["id"]), "exacta"
    parciales = [grupos[gid] for gid, ks in claves.items() if any(q in k for k in ks)]
    return sorted(parciales, key=lambda g: g["id"]), "parcial"


class AlmacenATTCK:
    """Índice en memoria con recarga perezosa: memoria → caché en disco → descarga."""

    def __init__(self, cache: CacheDisco, url: str = ATTCK_URL) -> None:
        self._cache = cache
        self._url = url
        self._candado = asyncio.Lock()
        self._consulta: Consulta | None = None

    @staticmethod
    def _fresca(consulta: Consulta) -> bool:
        return time.time() - consulta.consultado_en.timestamp() < TTL_S

    async def obtener(self, cliente: httpx.AsyncClient) -> Consulta:
        """Devuelve el índice (`datos`) con su fecha de construcción y si venía guardado."""
        consulta = self._consulta
        if consulta is None or not self._fresca(consulta):
            async with self._candado:
                consulta = self._consulta
                if consulta is None or not self._fresca(consulta):
                    self._consulta = await self._cargar(cliente)
                    return self._consulta
        return Consulta(consulta.datos, consulta.consultado_en, True)

    async def _cargar(self, cliente: httpx.AsyncClient) -> Consulta:
        clave = f"enterprise:{self._url}"
        entrada = await asyncio.to_thread(self._cache.obtener, "attck", clave, TTL_S)
        if entrada is not None and entrada.datos.get("formato") == FORMATO_INDICE:
            log.info("Índice ATT&CK cargado desde la caché")
            return Consulta(entrada.datos, datetime.fromtimestamp(entrada.guardado_en, UTC), True)

        log.info("Descargando el bundle de ATT&CK (unos 55 MB); puede tardar")
        bundle = await obtener_json(cliente, self._url, fuente=NOMBRE, max_bytes=MAX_BYTES)
        if bundle is None:
            raise ErrorFuente(f"{NOMBRE}: el bundle no está disponible (HTTP 404)")
        # Indexar unos 26.000 objetos bloquea alrededor de 1 s: se hace en un hilo.
        indice = await asyncio.to_thread(construir_indice, bundle)
        del bundle
        guardado_en = await asyncio.to_thread(self._cache.guardar, "attck", clave, indice)
        log.info(
            "Índice ATT&CK %s construido: %d grupos, %d técnicas",
            indice["version_attack"],
            len(indice["grupos"]),
            len(indice["tecnicas"]),
        )
        return Consulta(indice, datetime.fromtimestamp(guardado_en, UTC), False)
