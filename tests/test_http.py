"""Tests de sources/http.py con respx: reintentos, límites, redirecciones y errores."""

import httpx
import pytest
import respx

from mcp_agente_cti.config import USER_AGENT
from mcp_agente_cti.sources.http import ErrorFuente, LimitadorRitmo, nuevo_cliente, obtener_json

URL = "https://api.ejemplo.test/datos"
CLAVE = "clave-falsa-de-prueba-0123456789"


async def _get(**kwargs: object) -> object:
    async with nuevo_cliente() as cliente:
        return await obtener_json(cliente, URL, fuente="Prueba", **kwargs)  # type: ignore[arg-type]


@respx.mock
async def test_ok_con_user_agent_y_timeout() -> None:
    ruta = respx.get(URL).respond(json={"ok": True})
    assert await _get() == {"ok": True}
    peticion = ruta.calls.last.request
    assert peticion.headers["user-agent"] == USER_AGENT
    assert nuevo_cliente().timeout.read == 10.0


@respx.mock
async def test_404_devuelve_none() -> None:
    respx.get(URL).respond(404)
    assert await _get() is None


@respx.mock
async def test_429_reintenta_respetando_retry_after(sin_esperas: list[float]) -> None:
    ruta = respx.get(URL)
    ruta.side_effect = [
        httpx.Response(429, headers={"Retry-After": "3"}),
        httpx.Response(200, json=[1]),
    ]
    assert await _get() == [1]
    assert ruta.call_count == 2
    assert sin_esperas == [3.0]


@respx.mock
async def test_retry_after_acotado(sin_esperas: list[float]) -> None:
    respx.get(URL).side_effect = [
        httpx.Response(503, headers={"Retry-After": "99999"}),
        httpx.Response(200, json=1),
    ]
    await _get()
    assert sin_esperas == [10.0]


@respx.mock
async def test_5xx_agota_intentos() -> None:
    ruta = respx.get(URL).respond(500)
    with pytest.raises(ErrorFuente, match="HTTP 500, tras 3 intentos"):
        await _get()
    assert ruta.call_count == 3


@respx.mock
async def test_timeout() -> None:
    respx.get(URL).side_effect = httpx.ConnectTimeout("lento")
    with pytest.raises(ErrorFuente, match="tiempo de espera agotado"):
        await _get()


@respx.mock
async def test_error_de_red() -> None:
    respx.get(URL).side_effect = httpx.ConnectError("sin red")
    with pytest.raises(ErrorFuente, match="error de red"):
        await _get()


@respx.mock
async def test_no_sigue_redirecciones() -> None:
    respx.get(URL).respond(302, headers={"Location": "http://169.254.169.254/"})
    otro = respx.get("http://169.254.169.254/").respond(200, json={})
    with pytest.raises(ErrorFuente, match="redirección"):
        await _get()
    assert not otro.called


@respx.mock
async def test_403_sin_reintento_y_sin_filtrar_la_clave() -> None:
    ruta = respx.get(URL).respond(403)
    with pytest.raises(ErrorFuente) as exc:
        await _get(headers={"apiKey": CLAVE}, params={"q": "x"})
    assert ruta.call_count == 1
    assert "límite de uso" in str(exc.value)
    assert CLAVE not in str(exc.value)


@respx.mock
async def test_limite_de_tamano_por_cabecera() -> None:
    respx.get(URL).respond(200, headers={"Content-Length": "999999"}, content=b"{}")
    with pytest.raises(ErrorFuente, match="tamaño máximo"):
        await _get(max_bytes=1000)


@respx.mock
async def test_limite_de_tamano_en_streaming() -> None:
    respx.get(URL).respond(200, content=b"[" + b"1," * 2000 + b"1]")
    with pytest.raises(ErrorFuente, match="tamaño máximo"):
        await _get(max_bytes=1000)


@respx.mock
async def test_json_invalido() -> None:
    respx.get(URL).respond(200, content=b"<html>")
    with pytest.raises(ErrorFuente, match="JSON"):
        await _get()


async def test_limitador_espacia_peticiones(sin_esperas: list[float]) -> None:
    limitador = LimitadorRitmo(5.0)
    await limitador.esperar()
    await limitador.esperar()
    assert len(sin_esperas) == 1
    assert 4.0 < sin_esperas[0] <= 5.0
