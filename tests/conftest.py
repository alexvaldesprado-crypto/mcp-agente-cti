"""Fixtures comunes: sin esperas reales, caché temporal y respuestas de ejemplo."""

import json
from pathlib import Path
from typing import Any

import pytest

from mcp_agente_cti.cache import CacheDisco
from mcp_agente_cti.config import cargar_config
from mcp_agente_cti.dependencias import Dependencias
from mcp_agente_cti.sources import http
from mcp_agente_cti.sources.http import LimitadorRitmo

FIXTURES = Path(__file__).parent / "fixtures"


def cargar_fixture(nombre: str) -> Any:
    return json.loads((FIXTURES / nombre).read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def sin_esperas(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Reemplaza las esperas de reintentos y limitadores; registra cuánto se habría dormido."""
    esperas: list[float] = []

    async def dormir(segundos: float) -> None:
        esperas.append(segundos)

    monkeypatch.setattr(http, "_dormir", dormir)
    return esperas


@pytest.fixture
def deps(tmp_path: Path) -> Dependencias:
    """Dependencias sin claves y con caché en un directorio temporal."""
    config = cargar_config(entorno={}, archivo_env=tmp_path / "x", raiz=tmp_path)
    return Dependencias(config=config, cache=CacheDisco(tmp_path / "cache"))


@pytest.fixture
def nvd_json() -> Any:
    return cargar_fixture("nvd_cve_2024_3400.json")


@pytest.fixture
def kev_json() -> Any:
    return cargar_fixture("kev_mini.json")


@pytest.fixture
def epss_json() -> Any:
    return cargar_fixture("epss_cve_2024_3400.json")


__all__ = ["LimitadorRitmo", "cargar_fixture"]
