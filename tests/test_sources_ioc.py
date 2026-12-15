"""Tests de los parsers de VirusTotal, abuse.ch y AbuseIPDB, y del POST de consulta."""

import base64
from typing import Any

import pytest
import respx

from mcp_agente_cti.sources import abusech, abuseipdb, virustotal
from mcp_agente_cti.sources.http import ErrorFuente, consultar_json_post, nuevo_cliente
from mcp_agente_cti.validators import validar_ioc
from tests.conftest import cargar_fixture

EICAR = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


@pytest.fixture(scope="module")
def vt() -> Any:
    return cargar_fixture("virustotal.json")


@pytest.fixture(scope="module")
def ac() -> Any:
    return cargar_fixture("abusech.json")


# --- VirusTotal --------------------------------------------------------------------------


def test_vt_id_url_es_base64_sin_relleno() -> None:
    url = "http://malicioso.example/descarga.exe"
    ident = virustotal.id_url(url)
    assert "=" not in ident
    assert base64.urlsafe_b64decode(ident + "=" * (-len(ident) % 4)).decode() == url


def test_vt_parsear_ip(vt: Any) -> None:
    d = virustotal.parsear(vt["ip_8.8.8.8"])
    assert d is not None
    assert d["detecciones"] == {
        "maliciosos": 0,
        "sospechosos": 0,
        "inofensivos": 60,
        "no_detectados": 30,
    }
    assert (d["asn"], d["pais"], d["propietario_as"]) == (15169, "US", "GOOGLE")
    assert d["total_motores_que_detectan"] == 0
    assert "motores_que_detectan" not in d  # las listas vacías se omiten


def test_vt_parsear_hash(vt: Any) -> None:
    d = virustotal.parsear(vt["hash_eicar"])
    assert d is not None
    assert d["detecciones"]["maliciosos"] == 60
    assert len(d["motores_que_detectan"]) == virustotal.MAX_MOTORES
    assert d["total_motores_que_detectan"] == 60
    assert d["familias"] == ["eicar"]
    assert d["primera_vez"] == "2006-05-22"


@pytest.mark.parametrize("raw", [None, {}, {"data": []}, "x"])
def test_vt_parsear_vacio(raw: Any) -> None:
    assert virustotal.parsear(raw) is None


def test_vt_url_gui() -> None:
    ioc = validar_ioc("8.8.8.8")
    assert virustotal.url_gui(ioc) == "https://www.virustotal.com/gui/ip-address/8.8.8.8"


# --- abuse.ch ----------------------------------------------------------------------------


def test_threatfox(ac: Any) -> None:
    d = abusech.parsear_threatfox(ac["threatfox_dominio"])
    assert d is not None
    assert d["total"] == 1
    assert d["iocs"][0]["malware"] == "FamiliaInventada"
    assert d["iocs"][0]["url"] == "https://threatfox.abuse.ch/ioc/999001/"
    assert abusech.parsear_threatfox(ac["threatfox_sin_resultado"]) is None


def test_urlhaus(ac: Any) -> None:
    host = abusech.parsear_urlhaus(ac["urlhaus_host"], "host")
    assert host is not None
    assert len(host["urls"]) == 2
    assert host["etiquetas"] == ["exe", "inventado", "zip"]
    url = abusech.parsear_urlhaus(ac["urlhaus_url"], "url")
    assert url is not None
    assert url["payloads"][0]["sha256"] == EICAR
    assert abusech.parsear_urlhaus(ac["urlhaus_sin_resultado"], "host") is None


def test_malwarebazaar(ac: Any) -> None:
    d = abusech.parsear_malwarebazaar(ac["malwarebazaar_eicar"])
    assert d is not None
    assert d["muestras"][0]["firma"] == "EICAR-Test"
    assert d["muestras"][0]["yara"] == ["regla_inventada_eicar"]
    assert abusech.parsear_malwarebazaar(ac["malwarebazaar_sin_resultado"]) is None


@pytest.mark.parametrize("parser", ["threatfox", "malwarebazaar"])
def test_abusech_consulta_rechazada(ac: Any, parser: str) -> None:
    funcion = getattr(abusech, f"parsear_{parser}")
    with pytest.raises(ErrorFuente, match="rechazada"):
        funcion(ac["rechazada"])


def test_abusech_formato_invalido() -> None:
    with pytest.raises(ErrorFuente):
        abusech.parsear_threatfox(["no", "es", "dict"])


# --- AbuseIPDB ---------------------------------------------------------------------------


def test_abuseipdb() -> None:
    d = abuseipdb.parsear(cargar_fixture("abuseipdb.json"))
    assert d is not None
    assert d["puntaje_abuso"] == 0
    assert d["pais"] == "US"
    assert d["en_lista_blanca"] is True
    assert abuseipdb.parsear(None) is None
    with pytest.raises(ErrorFuente):
        abuseipdb.parsear({"errors": []})


# --- POST de consulta --------------------------------------------------------------------


@respx.mock
async def test_post_json_y_form() -> None:
    ruta = respx.post("https://api.ejemplo.test/consulta").respond(json={"ok": 1})
    async with nuevo_cliente() as cliente:
        await consultar_json_post(
            cliente, "https://api.ejemplo.test/consulta", fuente="P", json_body={"a": 1}
        )
        await consultar_json_post(
            cliente, "https://api.ejemplo.test/consulta", fuente="P", form={"b": "2"}
        )
    primera, segunda = ruta.calls
    assert primera.request.content == b'{"a":1}'
    assert segunda.request.content == b"b=2"


@respx.mock
async def test_post_no_sigue_redirecciones() -> None:
    respx.post("https://api.ejemplo.test/consulta").respond(307, headers={"Location": "/otra"})
    async with nuevo_cliente() as cliente:
        with pytest.raises(ErrorFuente, match="redirección"):
            await consultar_json_post(cliente, "https://api.ejemplo.test/consulta", fuente="P")
