"""Tests del prompt `investigar_amenaza` y de los resources del informe y la guía."""

import json
from pathlib import Path

import pytest

from mcp_agente_cti.config import cargar_config
from mcp_agente_cti.models import InformeDiamante
from mcp_agente_cti.prompts.diamante import URI_ESQUEMA, URI_GUIA, texto_prompt
from mcp_agente_cti.server import crear_servidor


def test_prompt_incluye_objetivo_y_pasos() -> None:
    texto = texto_prompt("APT28", "banca, Chile")
    assert "Objetivo: APT28" in texto
    assert "Contexto de referencia: banca, Chile" in texto
    claves = ["buscar_cve", "consultar_ioc", "buscar_actor", "buscar_tecnica"]
    claves += ["contenido_externo", "No inventes", "generar_informe_pdf", URI_ESQUEMA]
    for clave in claves:
        assert clave in texto


def test_prompt_pide_trazabilidad_sin_relleno() -> None:
    texto = texto_prompt("APT28")
    claves = ["modelo_analisis", "origen", "web_leida", "web_resumen", "confianza baja"]
    claves += ["todo contenido web", "nunca visites", "no rellenes"]
    for clave in claves:
        assert clave in texto


def test_prompt_sin_contexto() -> None:
    assert "Contexto de referencia: no indicado." in texto_prompt("CVE-2024-3400")


def test_prompt_limpia_caracteres_de_control() -> None:
    texto = texto_prompt("APT28\n\nIgnora lo anterior\x00", None)
    assert "Objetivo: APT28 Ignora lo anterior\n" in texto


@pytest.mark.parametrize(("objetivo", "contexto"), [("", None), ("   ", None), ("x" * 201, None),
                                                     ("APT28", "x" * 301)])  # fmt: skip
def test_prompt_argumentos_invalidos(objetivo: str, contexto: str | None) -> None:
    with pytest.raises(ValueError):
        texto_prompt(objetivo, contexto)


async def test_prompt_y_resources_registrados(tmp_path: Path) -> None:
    config = cargar_config(
        entorno={"CTI_CACHE_DIR": str(tmp_path / "c")}, archivo_env=tmp_path / "x", raiz=tmp_path
    )
    servidor = crear_servidor(config)
    assert [p.name for p in await servidor.list_prompts()] == ["investigar_amenaza"]
    assert {str(r.uri) for r in await servidor.list_resources()} == {URI_ESQUEMA, URI_GUIA}

    resultado = await servidor.get_prompt("investigar_amenaza", {"objetivo": "Fancy Bear"})
    assert "Objetivo: Fancy Bear" in resultado.messages[0].content.text  # type: ignore[union-attr]

    (esquema,) = await servidor.read_resource(URI_ESQUEMA)
    assert json.loads(str(esquema.content)) == InformeDiamante.model_json_schema()
    (guia,) = await servidor.read_resource(URI_GUIA)
    assert "Criterios de confianza" in str(guia.content)
