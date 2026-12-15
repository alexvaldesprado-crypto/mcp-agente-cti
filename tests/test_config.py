"""Tests de config.py: carga del entorno, rutas, ocultamiento de claves y logging a stderr."""

import logging
from pathlib import Path

import pytest

from mcp_agente_cti.config import (
    USER_AGENT,
    FormateadorSinSecretos,
    cargar_config,
    configurar_logging,
    preparar_directorio_informes,
)

CLAVE_FALSA = "clave-falsa-de-prueba-0123456789"


def test_sin_claves(tmp_path: Path) -> None:
    config = cargar_config(entorno={}, archivo_env=tmp_path / "no-existe", raiz=tmp_path)
    assert config.nvd_api_key is None
    assert config.vt_api_key is None
    assert config.secretos() == []
    assert config.cache_dir == tmp_path / "cache"
    assert config.informes_dir == tmp_path / "informes"
    assert config.log_level == "INFO"


def test_claves_vacias_son_none(tmp_path: Path) -> None:
    config = cargar_config(
        entorno={"VT_API_KEY": "   ", "NVD_API_KEY": ""}, archivo_env=tmp_path / "x", raiz=tmp_path
    )
    assert config.vt_api_key is None
    assert config.nvd_api_key is None


def test_lee_env_y_el_entorno_tiene_prioridad(tmp_path: Path) -> None:
    env = tmp_path / ".env"
    env.write_text(f"VT_API_KEY={CLAVE_FALSA}\nLOG_LEVEL=debug\nCTI_CACHE_DIR=./otra\n")
    config = cargar_config(entorno={"LOG_LEVEL": "WARNING"}, archivo_env=env, raiz=tmp_path)
    assert config.vt_api_key == CLAVE_FALSA
    assert config.log_level == "WARNING"
    assert config.cache_dir == tmp_path / "otra"


def test_env_no_contamina_os_environ(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VT_API_KEY", raising=False)
    env = tmp_path / ".env"
    env.write_text(f"VT_API_KEY={CLAVE_FALSA}\n")
    cargar_config(archivo_env=env, raiz=tmp_path)
    import os

    assert "VT_API_KEY" not in os.environ


def test_nivel_log_invalido_usa_info(tmp_path: Path) -> None:
    config = cargar_config(
        entorno={"LOG_LEVEL": "TRACE"}, archivo_env=tmp_path / "x", raiz=tmp_path
    )
    assert config.log_level == "INFO"


def test_repr_no_expone_claves(tmp_path: Path) -> None:
    config = cargar_config(
        entorno={"VT_API_KEY": CLAVE_FALSA, "NVD_API_KEY": CLAVE_FALSA + "x"},
        archivo_env=tmp_path / "x",
        raiz=tmp_path,
    )
    assert CLAVE_FALSA not in repr(config)
    assert CLAVE_FALSA not in str(config)


def test_user_agent() -> None:
    assert USER_AGENT.startswith("mcp-agente-cti/")


def test_formateador_enmascara_claves() -> None:
    formateador = FormateadorSinSecretos([CLAVE_FALSA])
    registro = logging.LogRecord(
        "prueba", logging.INFO, __file__, 1, "cabecera x-apikey=%s", (CLAVE_FALSA,), None
    )
    salida = formateador.format(registro)
    assert CLAVE_FALSA not in salida
    assert "x-apikey=***" in salida


def test_formateador_enmascara_tracebacks() -> None:
    formateador = FormateadorSinSecretos([CLAVE_FALSA])
    try:
        raise RuntimeError(f"fallo con {CLAVE_FALSA}")
    except RuntimeError:
        import sys

        registro = logging.LogRecord(
            "prueba", logging.ERROR, __file__, 1, "error", None, sys.exc_info()
        )
    salida = formateador.format(registro)
    assert "RuntimeError" in salida
    assert CLAVE_FALSA not in salida


def test_logging_solo_a_stderr(tmp_path: Path, capfd: pytest.CaptureFixture[str]) -> None:
    config = cargar_config(
        entorno={"VT_API_KEY": CLAVE_FALSA}, archivo_env=tmp_path / "x", raiz=tmp_path
    )
    raiz_previa = logging.getLogger().handlers[:]
    try:
        configurar_logging(config)
        logging.getLogger("mcp_agente_cti.prueba").warning("usando %s", CLAVE_FALSA)
        salida = capfd.readouterr()
    finally:
        logging.basicConfig(handlers=raiz_previa, force=True)
    assert salida.out == ""
    assert "usando ***" in salida.err
    assert CLAVE_FALSA not in salida.err


def test_ruta_absoluta_se_respeta(tmp_path: Path) -> None:
    destino = tmp_path / "drive" / "informes"
    config = cargar_config(
        entorno={"CTI_INFORMES_DIR": str(destino)}, archivo_env=tmp_path / "x", raiz=tmp_path / "p"
    )
    assert config.informes_dir == destino
    assert config.informes_dir.is_absolute()


def test_ruta_relativa_contra_raiz_no_cwd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    raiz = tmp_path / "proyecto"
    config = cargar_config(
        entorno={"CTI_INFORMES_DIR": "./salida"}, archivo_env=tmp_path / "x", raiz=raiz
    )
    assert config.informes_dir == raiz / "salida"


def test_preparar_directorio_informes_lo_crea(tmp_path: Path) -> None:
    destino = tmp_path / "a" / "b" / "informes"
    config = cargar_config(
        entorno={"CTI_INFORMES_DIR": str(destino)}, archivo_env=tmp_path / "x", raiz=tmp_path
    )
    assert preparar_directorio_informes(config) is True
    assert destino.is_dir()
    assert destino.stat().st_mode & 0o077 == 0  # solo el usuario
    assert preparar_directorio_informes(config) is True  # idempotente


def test_preparar_directorio_informes_falla_sin_excepcion(tmp_path: Path) -> None:
    archivo = tmp_path / "no-es-carpeta"
    archivo.write_text("x")
    config = cargar_config(
        entorno={"CTI_INFORMES_DIR": str(archivo / "informes")},
        archivo_env=tmp_path / "x",
        raiz=tmp_path,
    )
    assert preparar_directorio_informes(config) is False
