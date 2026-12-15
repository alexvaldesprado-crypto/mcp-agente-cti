"""Tests de sources/attck.py: construcción del índice, búsqueda y almacén con caché."""

import copy
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from mcp_agente_cti.cache import CacheDisco
from mcp_agente_cti.config import ATTCK_URL
from mcp_agente_cti.sources import attck
from mcp_agente_cti.sources.http import ErrorFuente, nuevo_cliente
from tests.conftest import cargar_fixture


@pytest.fixture(scope="module")
def bundle() -> Any:
    return cargar_fixture("attck_mini_bundle.json")


@pytest.fixture(scope="module")
def indice(bundle: Any) -> dict[str, Any]:
    return attck.construir_indice(bundle)


def test_url_es_attack_stix_data() -> None:
    assert ATTCK_URL.startswith("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/")


def test_indice_basico(indice: dict[str, Any]) -> None:
    assert indice["version_attack"] == "20.1"
    assert set(indice["grupos"]) == {"G0007", "G0016"}
    assert "Fancy Bear" in indice["grupos"]["G0007"]["alias"]
    assert "APT28" not in indice["grupos"]["G0007"]["alias"]  # el nombre no se repite
    assert indice["usa"]["G0007"] == ["S0023", "T1059.001", "T1566.001"]
    assert indice["software"]["S0023"]["tipo"] == "malware"


def test_descripcion_sin_citas_ni_enlaces(indice: dict[str, Any]) -> None:
    for grupo in indice["grupos"].values():
        assert "(Citation:" not in grupo["descripcion"]
        assert "](http" not in grupo["descripcion"]


def test_subtecnicas_con_nombre_completo(indice: dict[str, Any]) -> None:
    t = indice["tecnicas"]["T1059.001"]
    assert t["nombre"] == "Command and Scripting Interpreter: PowerShell"
    assert t["es_subtecnica"] is True
    assert t["tacticas"] == ["Execution"]
    assert indice["subtecnica_de"]["T1059.001"] == "T1059"


def test_deteccion_y_mitigaciones(indice: dict[str, Any]) -> None:
    assert indice["detectado_por"]["T1059.001"] == ["DET0455"]
    det = indice["detecciones"]["DET0455"]
    assert det["analiticas"][0]["id"] == "AN1252"
    assert "WinEventLog:Sysmon: EventCode=1" in det["analiticas"][0]["fuentes_log"]
    assert indice["mitigado_por"]["T1059.001"] == ["M1038", "M1042", "M1049"]


def test_revocados(indice: dict[str, Any]) -> None:
    assert indice["revocados"] == {"T1086": "T1059.001"}
    assert "T1086" not in indice["tecnicas"]


def test_ignora_objetos_deprecados(bundle: Any) -> None:
    modificado = copy.deepcopy(bundle)
    for o in modificado["objects"]:
        if o.get("name") == "APT29":
            o["x_mitre_deprecated"] = True
    assert set(attck.construir_indice(modificado)["grupos"]) == {"G0007"}


@pytest.mark.parametrize("bundle_malo", [None, [], {}, {"objects": "x"}, {"objects": []}])
def test_bundle_invalido(bundle_malo: Any) -> None:
    with pytest.raises(ErrorFuente):
        attck.construir_indice(bundle_malo)


@pytest.mark.parametrize(
    ("consulta", "ids", "tipo"),
    [
        ("Fancy Bear", ["G0007"], "exacta"),
        ("fancy-bear", ["G0007"], "exacta"),
        ("APT 28", ["G0007"], "exacta"),
        ("g0007", ["G0007"], "id"),
        ("Midnight Blizzard", ["G0016"], "exacta"),
        ("bear", ["G0007", "G0016"], "parcial"),
        ("Sofa", ["G0007"], "parcial"),
        ("AP", [], "exacta"),  # menos de 3 caracteres: sin búsqueda parcial
        ("G9999", [], "id"),
        ("Grupo Inexistente", [], "parcial"),
    ],
)
def test_buscar_grupos(indice: dict[str, Any], consulta: str, ids: list[str], tipo: str) -> None:
    grupos, coincidencia = attck.buscar_grupos(indice, consulta)
    assert [g["id"] for g in grupos] == ids
    assert coincidencia == tipo


# --- Almacén: memoria, caché en disco y descarga ------------------------------------------


@respx.mock
async def test_almacen_descarga_una_vez(tmp_path: Path, bundle: Any) -> None:
    ruta = respx.get(ATTCK_URL).respond(json=bundle)
    cache = CacheDisco(tmp_path)
    almacen = attck.AlmacenATTCK(cache)
    async with nuevo_cliente() as cliente:
        primera = await almacen.obtener(cliente)
        segunda = await almacen.obtener(cliente)
        # Un almacén nuevo (p. ej. tras reiniciar el servidor) usa la caché en disco.
        tercera = await attck.AlmacenATTCK(cache).obtener(cliente)
    assert ruta.call_count == 1
    assert (primera.desde_cache, segunda.desde_cache, tercera.desde_cache) == (False, True, True)
    assert tercera.datos["grupos"].keys() == primera.datos["grupos"].keys()


@respx.mock
async def test_almacen_error_de_red_no_se_cachea(tmp_path: Path, bundle: Any) -> None:
    ruta = respx.get(ATTCK_URL)
    ruta.side_effect = httpx.ConnectError("sin red")
    almacen = attck.AlmacenATTCK(CacheDisco(tmp_path))
    async with nuevo_cliente() as cliente:
        with pytest.raises(ErrorFuente, match="error de red"):
            await almacen.obtener(cliente)
        ruta.side_effect = None
        ruta.respond(json=bundle)
        consulta = await almacen.obtener(cliente)
    assert consulta.desde_cache is False
    assert "G0007" in consulta.datos["grupos"]
