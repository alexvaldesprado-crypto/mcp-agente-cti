"""Tests del servidor: creación y handshake MCP real por stdio (sin red)."""

import os
import subprocess
import sys
from pathlib import Path

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from mcp_agente_cti import __version__
from mcp_agente_cti.config import cargar_config
from mcp_agente_cti.server import NOMBRE_SERVIDOR, crear_servidor


def test_crear_servidor(tmp_path: Path) -> None:
    config = cargar_config(entorno={}, archivo_env=tmp_path / "x", raiz=tmp_path)
    servidor = crear_servidor(config)
    assert servidor.name == NOMBRE_SERVIDOR


def _entorno_hijo(tmp_path: Path) -> dict[str, str]:
    """Entorno mínimo para el subproceso, sin claves reales y con carpetas temporales."""
    entorno = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "LANG", "SYSTEMROOT")}
    entorno["LOG_LEVEL"] = "DEBUG"
    entorno["CTI_CACHE_DIR"] = str(tmp_path / "cache")
    entorno["CTI_INFORMES_DIR"] = str(tmp_path / "informes")
    return entorno


async def test_handshake_stdio(tmp_path: Path) -> None:
    """El servidor arranca, completa `initialize` y responde `tools/list` por stdio."""
    parametros = StdioServerParameters(
        command=sys.executable,
        args=["-m", "mcp_agente_cti.server"],
        env=_entorno_hijo(tmp_path),
    )
    with open(os.devnull, "w") as errlog:
        async with stdio_client(parametros, errlog=errlog) as (lectura, escritura):
            async with ClientSession(lectura, escritura) as sesion:
                inicio = await sesion.initialize()
                herramientas = await sesion.list_tools()
    assert inicio.server_info.name == NOMBRE_SERVIDOR
    assert inicio.server_info.version == __version__
    assert sorted(t.name for t in herramientas.tools) == [
        "buscar_actor",
        "buscar_cve",
        "buscar_tecnica",
        "consultar_ioc",
        "generar_informe_pdf",
    ]


def test_stdout_vacio_sin_cliente(tmp_path: Path) -> None:
    """Al arrancar y cerrar stdin sin mensajes, el servidor no escribe nada en stdout."""
    proceso = subprocess.run(  # noqa: S603 - comando fijo, sin entrada de usuario
        [sys.executable, "-m", "mcp_agente_cti.server"],
        input=b"",
        capture_output=True,
        env=_entorno_hijo(tmp_path),
        timeout=30,
        check=False,
    )
    assert proceso.stdout == b""
    assert b"Iniciando agente-cti" in proceso.stderr
    # La carpeta de informes se crea al iniciar (spec §6.5).
    assert (tmp_path / "informes").is_dir()
