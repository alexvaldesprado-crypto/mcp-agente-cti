"""Tests de cache.py: TTL, archivos, permisos y robustez."""

import os
import stat
from pathlib import Path

import pytest

from mcp_agente_cti.cache import CacheDisco, con_cache


class Reloj:
    def __init__(self, t: float = 1_000_000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


def test_guardar_y_obtener(tmp_path: Path) -> None:
    cache = CacheDisco(tmp_path)
    cache.guardar("nvd", "CVE-2024-3400", {"a": 1})
    entrada = cache.obtener("nvd", "CVE-2024-3400", ttl_s=60)
    assert entrada is not None
    assert entrada.datos == {"a": 1}


def test_ausente(tmp_path: Path) -> None:
    assert CacheDisco(tmp_path).obtener("nvd", "x", ttl_s=60) is None


def test_expira(tmp_path: Path) -> None:
    reloj = Reloj()
    cache = CacheDisco(tmp_path, reloj=reloj)
    cache.guardar("epss", "k", [1])
    reloj.t += 59
    assert cache.obtener("epss", "k", ttl_s=60) is not None
    reloj.t += 2
    assert cache.obtener("epss", "k", ttl_s=60) is None


def test_nombre_de_archivo_no_deriva_de_la_clave(tmp_path: Path) -> None:
    cache = CacheDisco(tmp_path / "cache")
    cache.guardar("nvd", "../../../etc/passwd", "x")
    archivos = list((tmp_path / "cache").rglob("*"))
    assert all(p.is_relative_to(tmp_path / "cache") for p in archivos)
    (archivo,) = [p for p in archivos if p.is_file()]
    assert archivo.parent == tmp_path / "cache" / "nvd"
    assert len(archivo.stem) == 64  # sha256


def test_permisos_restringidos(tmp_path: Path) -> None:
    cache = CacheDisco(tmp_path / "cache")
    cache.guardar("kev", "catalogo", {})
    (archivo,) = (tmp_path / "cache" / "kev").iterdir()
    assert stat.S_IMODE(archivo.stat().st_mode) == 0o600
    assert stat.S_IMODE((tmp_path / "cache" / "kev").stat().st_mode) == 0o700


def test_permisos_de_la_carpeta_raiz(tmp_path: Path) -> None:
    anterior = os.umask(0o002)  # umask permisiva: el modo no debe depender de ella
    try:
        CacheDisco(tmp_path / "cache").guardar("kev", "catalogo", {})
    finally:
        os.umask(anterior)
    assert stat.S_IMODE((tmp_path / "cache").stat().st_mode) == 0o700
    assert stat.S_IMODE((tmp_path / "cache" / "kev").stat().st_mode) == 0o700


@pytest.mark.parametrize("espacio", ["../x", "NVD", "", "a/b", "x" * 33])
def test_espacio_invalido(tmp_path: Path, espacio: str) -> None:
    with pytest.raises(ValueError):
        CacheDisco(tmp_path).guardar(espacio, "k", 1)


def test_archivo_corrupto_se_ignora(tmp_path: Path) -> None:
    cache = CacheDisco(tmp_path)
    cache.guardar("nvd", "k", 1)
    (archivo,) = (tmp_path / "nvd").iterdir()
    archivo.write_text("{no es json")
    assert cache.obtener("nvd", "k", ttl_s=60) is None


def test_fallo_de_escritura_no_propaga(tmp_path: Path) -> None:
    bloqueo = tmp_path / "archivo"
    bloqueo.write_text("x")
    cache = CacheDisco(bloqueo)  # el "directorio" es un archivo: mkdir falla
    cache.guardar("nvd", "k", 1)
    assert cache.obtener("nvd", "k", ttl_s=60) is None


async def test_con_cache_usa_la_caché(tmp_path: Path) -> None:
    cache = CacheDisco(tmp_path)
    llamadas = 0

    async def obtener() -> dict[str, int]:
        nonlocal llamadas
        llamadas += 1
        return {"v": llamadas}

    primera = await con_cache(cache, "epss", "k", 60, obtener)
    segunda = await con_cache(cache, "epss", "k", 60, obtener)
    assert (primera.desde_cache, segunda.desde_cache) == (False, True)
    assert segunda.datos == {"v": 1}
    assert llamadas == 1
    assert segunda.consultado_en == primera.consultado_en


async def test_con_cache_no_guarda_none(tmp_path: Path) -> None:
    cache = CacheDisco(tmp_path)

    async def obtener() -> None:
        return None

    resultado = await con_cache(cache, "nvd", "k", 60, obtener)
    assert resultado.datos is None
    assert not (tmp_path / "nvd").exists()
