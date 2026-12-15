"""Tests de los parsers de NVD, KEV y EPSS (sin red)."""

from typing import Any

import pytest

from mcp_agente_cti.sources import epss, kev, nvd
from mcp_agente_cti.sources.http import ErrorFuente


def test_nvd_parsear(nvd_json: Any) -> None:
    d = nvd.parsear(nvd_json)
    assert d is not None
    assert d["cve_id"] == "CVE-2024-3400"
    assert d["publicado"] == "2024-04-12"
    assert d["descripcion"].startswith("A command injection")  # prioriza inglés
    assert d["cvss"]["version"] == "4.0"
    assert [c["version"] for c in d["cvss_adicionales"]] == ["3.1"]
    assert d["cvss_adicionales"][0]["fuente"] == "nvd@nist.gov"  # Primary primero
    assert d["cwe"] == ["CWE-20", "CWE-77"]
    assert d["productos_afectados"] == [
        "cpe:2.3:o:paloaltonetworks:pan-os:*:*:*:*:*:*:*:* (>= 11.1.0, < 11.1.2)",
        "cpe:2.3:o:paloaltonetworks:pan-os:*:*:*:*:*:*:*:* (>= 10.2.0, < 10.2.9)",
    ]
    assert d["total_referencias"] == 2
    assert d["referencias"][0]["tags"] == ["Vendor Advisory"]


@pytest.mark.parametrize("raw", [{"vulnerabilities": []}, {}, [], None, "x"])
def test_nvd_sin_resultado(raw: Any) -> None:
    assert nvd.parsear(raw) is None


def test_nvd_intervalo() -> None:
    assert nvd.intervalo_s(con_clave=False) > nvd.intervalo_s(con_clave=True)


def test_kev_indexar_y_estado(kev_json: Any) -> None:
    catalogo = kev.indexar(kev_json)
    incluido = kev.estado(catalogo, "CVE-2021-44228")
    assert incluido["incluido"] is True
    assert incluido["ransomware_conocido"] == "Known"
    assert incluido["fecha_agregado"] == "2021-12-10"
    assert incluido["catalogo_version"] == "2026.12.14"
    assert kev.estado(catalogo, "CVE-2099-0001") == {
        "incluido": False,
        "catalogo_version": "2026.12.14",
    }


@pytest.mark.parametrize("feed", [{}, [], {"vulnerabilities": "x"}, None])
def test_kev_formato_invalido(feed: Any) -> None:
    with pytest.raises(ErrorFuente, match="formato"):
        kev.indexar(feed)


def test_epss_parsear(epss_json: Any) -> None:
    assert epss.parsear(epss_json, "CVE-2024-3400") == {
        "puntaje": 0.94358,
        "percentil": 0.99952,
        "fecha": "2026-12-14",
    }
    assert epss.parsear({"data": []}, "CVE-2024-3400") is None


def test_epss_formato_invalido() -> None:
    with pytest.raises(ErrorFuente):
        epss.parsear({"status": "OK"}, "CVE-2024-3400")
