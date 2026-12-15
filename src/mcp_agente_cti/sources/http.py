"""Cliente HTTP común de las fuentes: timeout, reintentos, ritmo y límites de tamaño.

Adaptado de `tools/base.py` de mi-agente-cti, sin `tenacity` ni `cachetools`.

Controles de seguridad:
- `follow_redirects=False`: una redirección podría llevar la petición a otro host. Las URLs
  base son fijas (config.py) y una respuesta 3xx se trata como error.
- Tamaño máximo por respuesta, leída en streaming: un servidor comprometido o un error no
  puede agotar la memoria del proceso.
- Los mensajes de error no incluyen cabeceras ni parámetros (donde viajan las claves).
"""

from __future__ import annotations

import asyncio
import json
import logging
import random
import time
from dataclasses import dataclass
from typing import Any, Literal

import httpx

from mcp_agente_cti.config import HTTP_TIMEOUT_S, USER_AGENT

log = logging.getLogger(__name__)

MAX_BYTES_POR_DEFECTO = 5 * 1024 * 1024
MAX_RETRY_AFTER_S = 10.0
INTENTOS_POR_DEFECTO = 3

#: Punto único de espera (los tests lo reemplazan para no dormir).
_dormir = asyncio.sleep


class ErrorFuente(Exception):
    """Fallo definitivo al consultar una fuente. El mensaje es apto para devolver al host."""


class _Reintentable(Exception):
    def __init__(self, mensaje: str, espera: float | None = None) -> None:
        super().__init__(mensaje)
        self.espera = espera


class LimitadorRitmo:
    """Intervalo mínimo entre peticiones a una misma fuente (un solo proceso)."""

    def __init__(self, intervalo_s: float) -> None:
        self.intervalo_s = intervalo_s
        self._candado = asyncio.Lock()
        self._ultima = float("-inf")

    async def esperar(self) -> None:
        if self.intervalo_s <= 0:
            return
        async with self._candado:
            espera = self._ultima + self.intervalo_s - time.monotonic()
            if espera > 0:
                await _dormir(espera)
            self._ultima = time.monotonic()


def nuevo_cliente() -> httpx.AsyncClient:
    """Cliente con timeout explícito, User-Agent identificable y sin seguir redirecciones."""
    return httpx.AsyncClient(
        timeout=httpx.Timeout(HTTP_TIMEOUT_S),
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        follow_redirects=False,
    )


def _retry_after(valor: str | None) -> float | None:
    try:
        return min(max(float(valor), 0.0), MAX_RETRY_AFTER_S) if valor else None
    except ValueError:
        return None


async def _leer_limitado(respuesta: httpx.Response, max_bytes: int, fuente: str) -> bytes:
    largo = respuesta.headers.get("content-length")
    if largo and largo.isdigit() and int(largo) > max_bytes:
        raise ErrorFuente(f"{fuente}: la respuesta supera el tamaño máximo permitido")
    partes: list[bytes] = []
    total = 0
    async for bloque in respuesta.aiter_bytes():
        total += len(bloque)
        if total > max_bytes:
            raise ErrorFuente(f"{fuente}: la respuesta supera el tamaño máximo permitido")
        partes.append(bloque)
    return b"".join(partes)


@dataclass(frozen=True)
class _Peticion:
    metodo: Literal["GET", "POST"]
    url: str
    fuente: str
    params: dict[str, str] | None = None
    headers: dict[str, str] | None = None
    json_body: dict[str, Any] | None = None
    form: dict[str, str] | None = None


async def _un_intento(cliente: httpx.AsyncClient, p: _Peticion, max_bytes: int) -> Any | None:
    async with cliente.stream(
        p.metodo, p.url, params=p.params, headers=p.headers, json=p.json_body, data=p.form
    ) as respuesta:
        estado = respuesta.status_code
        if estado == 404:
            return None
        if estado == 429 or estado >= 500:
            raise _Reintentable(
                f"{p.fuente}: el servicio respondió HTTP {estado}",
                _retry_after(respuesta.headers.get("retry-after")),
            )
        if 300 <= estado < 400:
            raise ErrorFuente(f"{p.fuente}: redirección HTTP {estado} no permitida")
        if estado >= 400:
            detalle = " (¿límite de uso o clave inválida?)" if estado in (401, 403) else ""
            raise ErrorFuente(f"{p.fuente}: el servicio respondió HTTP {estado}{detalle}")
        cuerpo = await _leer_limitado(respuesta, max_bytes, p.fuente)
    try:
        return json.loads(cuerpo)
    except ValueError as e:
        raise ErrorFuente(f"{p.fuente}: la respuesta no es JSON válido") from e


async def _con_reintentos(
    cliente: httpx.AsyncClient,
    peticion: _Peticion,
    limitador: LimitadorRitmo | None,
    max_bytes: int,
    intentos: int,
    espera_base_s: float,
) -> Any | None:
    fuente = peticion.fuente
    for intento in range(1, intentos + 1):
        if limitador is not None:
            await limitador.esperar()
        try:
            return await _un_intento(cliente, peticion, max_bytes)
        except _Reintentable as e:
            mensaje, espera = str(e), e.espera
        except httpx.TimeoutException:
            mensaje, espera = f"{fuente}: tiempo de espera agotado", None
        except httpx.TransportError as e:
            mensaje, espera = f"{fuente}: error de red ({type(e).__name__})", None
        if intento == intentos:
            raise ErrorFuente(f"{mensaje}, tras {intentos} intentos")
        if espera is None:
            espera = espera_base_s * 2 ** (intento - 1) + random.uniform(0, espera_base_s / 2)  # noqa: S311
        log.warning("%s; reintento %d/%d en %.1f s", mensaje, intento, intentos - 1, espera)
        await _dormir(espera)
    raise AssertionError("inalcanzable")  # pragma: no cover


async def obtener_json(
    cliente: httpx.AsyncClient,
    url: str,
    *,
    fuente: str,
    params: dict[str, str] | None = None,
    headers: dict[str, str] | None = None,
    limitador: LimitadorRitmo | None = None,
    max_bytes: int = MAX_BYTES_POR_DEFECTO,
    intentos: int = INTENTOS_POR_DEFECTO,
    espera_base_s: float = 1.0,
) -> Any | None:
    """GET de un JSON. Devuelve None si la fuente responde 404.

    Reintenta ante 429, 5xx, timeouts y errores de red, respetando `Retry-After` (acotado).
    Lanza `ErrorFuente` ante cualquier fallo definitivo.
    """
    peticion = _Peticion("GET", url, fuente, params=params, headers=headers)
    return await _con_reintentos(cliente, peticion, limitador, max_bytes, intentos, espera_base_s)


async def consultar_json_post(
    cliente: httpx.AsyncClient,
    url: str,
    *,
    fuente: str,
    json_body: dict[str, Any] | None = None,
    form: dict[str, str] | None = None,
    headers: dict[str, str] | None = None,
    limitador: LimitadorRitmo | None = None,
    max_bytes: int = MAX_BYTES_POR_DEFECTO,
    intentos: int = INTENTOS_POR_DEFECTO,
    espera_base_s: float = 1.0,
) -> Any | None:
    """POST de **consulta** (idempotente, p. ej. las APIs de abuse.ch). Mismos controles que
    `obtener_json`. Nunca usar para enviar muestras ni URLs a analizar."""
    peticion = _Peticion("POST", url, fuente, headers=headers, json_body=json_body, form=form)
    return await _con_reintentos(cliente, peticion, limitador, max_bytes, intentos, espera_base_s)
