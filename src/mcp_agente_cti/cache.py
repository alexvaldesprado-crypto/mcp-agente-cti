"""Caché en disco con TTL, para no agotar los límites de las APIs (spec §5 y §9).

- Cada entrada es un JSON en `CTI_CACHE_DIR/<espacio>/<sha256 de la clave>.json`: el nombre
  del archivo nunca deriva directamente de una entrada de usuario.
- Escritura atómica (archivo temporal + `os.replace`) y permisos 0600 / 0700.
- Un archivo corrupto o ilegible se trata como ausente: la caché nunca tumba una consulta.
- Solo se guardan respuestas válidas, nunca errores.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import tempfile
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

_RE_ESPACIO = re.compile(r"[a-z0-9_]{1,32}")


@dataclass(frozen=True)
class EntradaCache:
    datos: Any
    guardado_en: float  # epoch, segundos


class CacheDisco:
    """Caché clave → JSON con expiración por TTL, guardada en `directorio`."""

    def __init__(self, directorio: Path, reloj: Any = time.time) -> None:
        self.directorio = directorio
        self._reloj = reloj

    def _ruta(self, espacio: str, clave: str) -> Path:
        if not _RE_ESPACIO.fullmatch(espacio):
            raise ValueError(f"espacio de caché inválido: {espacio!r}")
        nombre = hashlib.sha256(clave.encode("utf-8")).hexdigest()
        return self.directorio / espacio / f"{nombre}.json"

    def obtener(self, espacio: str, clave: str, ttl_s: float) -> EntradaCache | None:
        """Devuelve la entrada si existe y no ha expirado; si no, None."""
        ruta = self._ruta(espacio, clave)
        try:
            contenido = json.loads(ruta.read_text(encoding="utf-8"))
            guardado_en = float(contenido["guardado_en"])
            datos = contenido["datos"]
        except FileNotFoundError:
            return None
        except (OSError, ValueError, KeyError, TypeError) as e:
            log.warning("Entrada de caché ilegible en %s/%s: %s", espacio, ruta.name, e)
            return None
        if self._reloj() - guardado_en > ttl_s:
            return None
        return EntradaCache(datos, guardado_en)

    def guardar(self, espacio: str, clave: str, datos: Any) -> float:
        """Guarda `datos` (serializable a JSON). Devuelve el instante de guardado.

        Un fallo de escritura se registra y no se propaga: la consulta sigue siendo válida.
        """
        guardado_en = self._reloj()
        ruta = self._ruta(espacio, clave)
        try:
            # `mkdir(parents=True)` aplica `mode` solo a la última carpeta: la raíz va aparte.
            self.directorio.mkdir(mode=0o700, parents=True, exist_ok=True)
            ruta.parent.mkdir(mode=0o700, exist_ok=True)
            descriptor, temporal = tempfile.mkstemp(dir=ruta.parent, suffix=".tmp")
            try:
                with os.fdopen(descriptor, "w", encoding="utf-8") as archivo:
                    json.dump({"guardado_en": guardado_en, "datos": datos}, archivo)
                os.chmod(temporal, 0o600)
                os.replace(temporal, ruta)
            except BaseException:
                Path(temporal).unlink(missing_ok=True)
                raise
        except OSError as e:
            log.warning("No se pudo escribir la caché %s/%s: %s", espacio, ruta.name, e)
        return guardado_en


@dataclass(frozen=True)
class Consulta:
    """Resultado de consultar una fuente: datos, cuándo se obtuvieron y si vienen de caché."""

    datos: Any
    consultado_en: datetime
    desde_cache: bool


async def con_cache(
    cache: CacheDisco,
    espacio: str,
    clave: str,
    ttl_s: float,
    obtener: Callable[[], Awaitable[Any]],
) -> Consulta:
    """Devuelve la entrada vigente de la caché o llama a `obtener()` y guarda el resultado.

    Un resultado `None` (p. ej. 404) no se guarda: el dato podría publicarse más tarde.
    """
    entrada = cache.obtener(espacio, clave, ttl_s)
    if entrada is not None:
        log.debug("Caché vigente: %s", espacio)
        return Consulta(entrada.datos, datetime.fromtimestamp(entrada.guardado_en, UTC), True)
    datos = await obtener()
    if datos is None:
        return Consulta(None, datetime.now(UTC), False)
    guardado_en = cache.guardar(espacio, clave, datos)
    return Consulta(datos, datetime.fromtimestamp(guardado_en, UTC), False)
