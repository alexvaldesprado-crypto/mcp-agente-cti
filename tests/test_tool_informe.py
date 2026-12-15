"""Tests de la tool `generar_informe_pdf`: escritura segura y apertura del PDF."""

import copy
import os
import stat
import subprocess
from pathlib import Path
from typing import Any

import pytest

from mcp_agente_cti.cache import CacheDisco
from mcp_agente_cti.config import cargar_config
from mcp_agente_cti.dependencias import Dependencias
from mcp_agente_cti.models import InformeDiamante
from mcp_agente_cti.server import crear_servidor
from mcp_agente_cti.tools import informe as modulo
from mcp_agente_cti.tools.informe import abrir_pdf, generar_informe_pdf, guardar_pdf
from tests.conftest import cargar_fixture


@pytest.fixture
def datos() -> dict[str, Any]:
    return copy.deepcopy(cargar_fixture("informe_ejemplo.json"))


@pytest.fixture
def carpeta(tmp_path: Path) -> Path:
    return tmp_path / "informes"


@pytest.fixture
def deps(tmp_path: Path, carpeta: Path) -> Dependencias:
    config = cargar_config(
        entorno={"CTI_INFORMES_DIR": str(carpeta)}, archivo_env=tmp_path / "x", raiz=tmp_path
    )
    return Dependencias(config=config, cache=CacheDisco(tmp_path / "cache"))


class PopenFalso:
    """Sustituto de subprocess.Popen que registra la llamada."""

    llamadas: list[tuple[list[str], dict[str, Any]]] = []
    codigo: int | None = None  # None: sigue en ejecución (timeout al esperar)

    def __init__(self, args: list[str], **kwargs: Any) -> None:
        PopenFalso.llamadas.append((args, kwargs))

    def wait(self, timeout: float) -> int:
        if PopenFalso.codigo is None:
            raise subprocess.TimeoutExpired("visor", timeout)
        return PopenFalso.codigo


@pytest.fixture
def popen(monkeypatch: pytest.MonkeyPatch) -> type[PopenFalso]:
    PopenFalso.llamadas = []
    PopenFalso.codigo = None
    monkeypatch.setattr(modulo.subprocess, "Popen", PopenFalso)
    monkeypatch.setattr(modulo.shutil, "which", lambda p: f"/usr/bin/{p}")
    monkeypatch.setattr(modulo.sys, "platform", "linux")
    return PopenFalso


# --- Generación y escritura --------------------------------------------------------------


async def test_genera_en_ruta_absoluta(
    deps: Dependencias, carpeta: Path, datos: dict[str, Any], popen: Any
) -> None:
    r = await generar_informe_pdf(InformeDiamante(**datos), False, deps)
    ruta = Path(r["ruta"])
    assert ruta.is_absolute()
    assert ruta.parent == carpeta.resolve()
    assert r["nombre_archivo"] == "2026-12-15_CVE-2024-3400.pdf"
    assert r["paginas"] >= 1
    assert r["abierto"] is False and "aviso" not in r
    assert ruta.read_bytes().startswith(b"%PDF-")
    assert stat.S_IMODE(ruta.stat().st_mode) == 0o600
    assert stat.S_IMODE(carpeta.stat().st_mode) == 0o700  # la crea si no existe
    assert popen.llamadas == []  # sin `abrir` no se ejecuta nada


async def test_no_sobrescribe(deps: Dependencias, datos: dict[str, Any]) -> None:
    informe = InformeDiamante(**datos)
    nombres = [
        (await generar_informe_pdf(informe, False, deps))["nombre_archivo"] for _ in range(3)
    ]
    assert nombres == [
        "2026-12-15_CVE-2024-3400.pdf",
        "2026-12-15_CVE-2024-3400_2.pdf",
        "2026-12-15_CVE-2024-3400_3.pdf",
    ]


@pytest.mark.parametrize(
    ("objetivo", "nombre"),
    [
        ("../../etc/passwd", "2026-12-15_etc_passwd.pdf"),
        ("APT28 / Fancy Bear", "2026-12-15_APT28_Fancy_Bear.pdf"),
        ("malicioso[.]example", "2026-12-15_malicioso_example.pdf"),
        ("...", "2026-12-15_informe.pdf"),
    ],
)
async def test_nombre_sanitizado(
    deps: Dependencias, carpeta: Path, datos: dict[str, Any], objetivo: str, nombre: str
) -> None:
    datos["objetivo"] = objetivo
    r = await generar_informe_pdf(InformeDiamante(**datos), False, deps)
    assert r["nombre_archivo"] == nombre
    assert Path(r["ruta"]).parent == carpeta.resolve()


def test_no_sigue_enlaces_simbolicos(tmp_path: Path, carpeta: Path, datos: dict[str, Any]) -> None:
    carpeta.mkdir()
    victima = tmp_path / "archivo_importante"
    victima.write_text("no tocar")
    (carpeta / "2026-12-15_CVE-2024-3400.pdf").symlink_to(victima)
    ruta = guardar_pdf(b"%PDF-falso", InformeDiamante(**datos), carpeta)
    assert ruta.name == "2026-12-15_CVE-2024-3400_2.pdf"
    assert victima.read_text() == "no tocar"


async def test_carpeta_no_escribible(tmp_path: Path, datos: dict[str, Any]) -> None:
    bloqueo = tmp_path / "es_un_archivo"
    bloqueo.write_text("x")
    config = cargar_config(
        entorno={"CTI_INFORMES_DIR": str(bloqueo / "informes")},
        archivo_env=tmp_path / "x",
        raiz=tmp_path,
    )
    deps = Dependencias(config=config, cache=CacheDisco(tmp_path / "c"))
    r = await generar_informe_pdf(InformeDiamante(**datos), False, deps)
    assert set(r) == {"error"}
    assert "No se pudo escribir" in r["error"]


# --- Apertura ----------------------------------------------------------------------------


async def test_abrir_lanza_visor_sin_shell(
    deps: Dependencias, datos: dict[str, Any], popen: Any
) -> None:
    r = await generar_informe_pdf(InformeDiamante(**datos), True, deps)
    assert r["abierto"] is True and "aviso" not in r
    ((args, kwargs),) = popen.llamadas
    assert args == ["/usr/bin/xdg-open", r["ruta"]]
    assert kwargs["shell"] is False
    # El visor no puede heredar el stdout del servidor (canal del protocolo MCP).
    assert kwargs["stdout"] is subprocess.DEVNULL
    assert kwargs["stdin"] is subprocess.DEVNULL
    assert kwargs["stderr"] is subprocess.DEVNULL


async def test_abrir_en_macos_usa_open(
    deps: Dependencias, datos: dict[str, Any], popen: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(modulo.sys, "platform", "darwin")
    await generar_informe_pdf(InformeDiamante(**datos), True, deps)
    assert popen.llamadas[0][0][0] == "/usr/bin/open"


async def test_fallo_del_visor_no_impide_el_pdf(
    deps: Dependencias, datos: dict[str, Any], popen: Any
) -> None:
    popen.codigo = 3
    r = await generar_informe_pdf(InformeDiamante(**datos), True, deps)
    assert r["abierto"] is False
    assert "entorno gráfico" in r["aviso"]
    assert Path(r["ruta"]).is_file()


async def test_sin_xdg_open(
    deps: Dependencias, datos: dict[str, Any], popen: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(modulo.shutil, "which", lambda p: None)
    r = await generar_informe_pdf(InformeDiamante(**datos), True, deps)
    assert r["abierto"] is False
    assert "xdg-open" in r["aviso"]
    assert popen.llamadas == []


def test_abrir_rechaza_rutas_fuera_de_la_carpeta(tmp_path: Path, carpeta: Path, popen: Any) -> None:
    carpeta.mkdir()
    fuera = tmp_path / "otro.pdf"
    fuera.write_bytes(b"%PDF")
    assert abrir_pdf(fuera, carpeta)[0] is False
    no_pdf = carpeta / "script.sh"
    no_pdf.write_text("echo")
    assert abrir_pdf(no_pdf, carpeta)[0] is False
    enlace = carpeta / "enlace.pdf"
    enlace.symlink_to(fuera)
    assert abrir_pdf(enlace, carpeta)[0] is False
    assert abrir_pdf(carpeta / "no_existe.pdf", carpeta)[0] is False
    assert popen.llamadas == []


# --- Registro ----------------------------------------------------------------------------


async def test_tool_registrada(tmp_path: Path, carpeta: Path, datos: dict[str, Any]) -> None:
    config = cargar_config(
        entorno={"CTI_INFORMES_DIR": str(carpeta), "CTI_CACHE_DIR": str(tmp_path / "c")},
        archivo_env=tmp_path / "x",
        raiz=tmp_path,
    )
    servidor = crear_servidor(config)
    tool = next(t for t in await servidor.list_tools() if t.name == "generar_informe_pdf")
    assert "abrir: true" in (tool.description or "")
    assert tool.annotations is not None and tool.annotations.read_only_hint is False
    assert "informe" in tool.input_schema["required"]
    r = await servidor.call_tool("generar_informe_pdf", {"informe": datos})
    assert r.structured_content is not None
    assert os.path.isfile(r.structured_content["ruta"])
