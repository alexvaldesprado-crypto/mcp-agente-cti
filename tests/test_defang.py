"""Tests de defang.py."""

import pytest

from mcp_agente_cti.defang import defang_host, defang_ioc, defang_texto, defang_url


@pytest.mark.parametrize(
    ("url", "esperado"),
    [
        ("https://malo.example/a.php?x=1.2", "hxxps://malo[.]example/a.php?x=1.2"),
        ("http://user@malo.example:8080/", "hxxp://user@malo[.]example:8080/"),
        ("HTTP://8.8.8.8/x", "hxxp://8[.]8[.]8[.]8/x"),
        ("http://[2001:4860::8888]/", "hxxp://[2001:4860::8888]/"),
        ("ftp://malo.example/f", "fxp://malo[.]example/f"),
    ],
)
def test_defang_url(url: str, esperado: str) -> None:
    assert defang_url(url) == esperado


def test_defang_host() -> None:
    assert defang_host("malo.example") == "malo[.]example"
    assert defang_host("2001:4860::8888") == "2001[:]4860[:][:]8888"


@pytest.mark.parametrize(
    ("tipo", "valor", "esperado"),
    [
        ("ip", "8.8.8.8", "8[.]8[.]8[.]8"),
        ("dominio", "malo.example", "malo[.]example"),
        ("url", "http://malo.example/", "hxxp://malo[.]example/"),
        ("hash", "a" * 64, "a" * 64),
    ],
)
def test_defang_ioc(tipo: str, valor: str, esperado: str) -> None:
    assert defang_ioc(tipo, valor) == esperado


def test_defang_texto() -> None:
    texto = "Descarga desde https://malo.example/x.exe, C2 en 8.8.4.4 y malo.example."
    assert defang_texto(texto, ("malo.example",)) == (
        "Descarga desde hxxps://malo[.]example/x.exe, C2 en 8[.]8[.]4[.]4 y malo[.]example."
    )


def test_defang_texto_no_toca_versiones_ni_texto_normal() -> None:
    assert defang_texto("PAN-OS 10.2.9 y versión 1.2.3") == "PAN-OS 10.2.9 y versión 1.2.3"
    assert defang_texto("sin indicadores") == "sin indicadores"
