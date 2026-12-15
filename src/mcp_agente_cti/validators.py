"""Validación y normalización de toda entrada de usuario antes de usarla (spec §6 y §9).

Cada función devuelve el valor normalizado o lanza `ErrorValidacion` con un mensaje claro en
español. Los mensajes nunca repiten la entrada completa: solo un extracto corto y escapado.

Decisiones de seguridad (más estrictas que el mínimo de la spec):
- Se rechazan caracteres de control y bytes nulos en cualquier entrada.
- Se aceptan IOCs *defanged* (`hxxp://`, `[.]`, `[:]`) y se revierten antes de validar.
- Las IPs (y los hosts IP de las URLs) deben ser públicas: una IP privada, loopback o
  reservada no tiene valor de reputación y enviarla a un tercero filtraría información interna.
- Ninguna función resuelve DNS ni hace peticiones: validar un IOC nunca lo contacta.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit

TipoIOC = Literal["ip", "dominio", "hash", "url"]
TipoHash = Literal["md5", "sha1", "sha256"]
TIPOS_IOC: tuple[TipoIOC, ...] = ("ip", "dominio", "hash", "url")

MAX_LARGO_CVE = 32
MAX_LARGO_DOMINIO = 253
MAX_LARGO_URL = 2048
MAX_LARGO_ARCHIVO = 80

_RE_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_RE_TECNICA = re.compile(r"T\d{4}(?:\.\d{3})?", re.IGNORECASE)
_RE_ACTOR = re.compile(r"[\w\s.\-]{2,64}")
_RE_HEX = re.compile(r"[0-9a-f]+")
# RFC 1035 simplificada: etiquetas de 1 a 63 caracteres alfanuméricos o guiones, sin guion
# al inicio ni al final; TLD alfabético o IDN en punycode (xn--).
_RE_ETIQUETA = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_RE_TLD = re.compile(r"[a-z]{2,63}|xn--[a-z0-9-]{1,59}")
_RE_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_RE_NO_SEGURO_ARCHIVO = re.compile(r"[^A-Za-z0-9_-]+")
_LARGOS_HASH: dict[int, TipoHash] = {32: "md5", 40: "sha1", 64: "sha256"}
_REFANG: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^hxxp", re.IGNORECASE), "http"),
    (re.compile(r"\[\.\]|\(\.\)|\[dot\]", re.IGNORECASE), "."),
    (re.compile(r"\[:\]"), ":"),
)


class ErrorValidacion(ValueError):
    """La entrada no cumple el formato esperado. El mensaje es apto para devolver al host."""


@dataclass(frozen=True)
class IOCValidado:
    """IOC normalizado y listo para consultar en una API de reputación."""

    tipo: TipoIOC
    valor: str
    tipo_hash: TipoHash | None = None


def _extracto(valor: object, largo: int = 40) -> str:
    """Fragmento corto y escapado de una entrada, para incluirlo en un mensaje de error."""
    texto = repr(str(valor))
    return texto if len(texto) <= largo else texto[: largo - 1] + "…"


def _texto(valor: object, campo: str, max_largo: int) -> str:
    """Comprueba que sea texto no vacío, sin caracteres de control y de largo acotado."""
    if not isinstance(valor, str):
        raise ErrorValidacion(f"{campo}: se esperaba texto")
    valor = valor.strip()
    if not valor:
        raise ErrorValidacion(f"{campo}: no puede estar vacío")
    if len(valor) > max_largo:
        raise ErrorValidacion(f"{campo}: supera el largo máximo ({max_largo} caracteres)")
    if _RE_CONTROL.search(valor):
        raise ErrorValidacion(f"{campo}: contiene caracteres de control")
    return valor


def refang(valor: str) -> str:
    """Revierte el *defang* habitual (`hxxp`, `[.]`, `(.)`, `[dot]`, `[:]`)."""
    for patron, reemplazo in _REFANG:
        valor = patron.sub(reemplazo, valor)
    return valor


# --- CVE y ATT&CK -------------------------------------------------------------------------


def validar_cve(valor: object) -> str:
    """`cve-2024-3400` → `CVE-2024-3400`. Formato `CVE-AAAA-NNNN` (4 o más dígitos)."""
    texto = _texto(valor, "cve_id", MAX_LARGO_CVE)
    if not _RE_CVE.fullmatch(texto):
        raise ErrorValidacion(
            f"cve_id: {_extracto(texto)} no tiene el formato CVE-AAAA-NNNN (p. ej. CVE-2024-3400)"
        )
    return texto.upper()


def validar_tecnica_id(valor: object) -> str:
    """`t1059.001` → `T1059.001`. Formato `T####` o `T####.###`."""
    texto = _texto(valor, "tecnica_id", 9)
    if not _RE_TECNICA.fullmatch(texto):
        raise ErrorValidacion(
            f"tecnica_id: {_extracto(texto)} no tiene el formato T#### o T####.### "
            "(p. ej. T1059.001)"
        )
    return texto.upper()


def validar_nombre_actor(valor: object) -> str:
    """Nombre o alias de un grupo: 2 a 64 caracteres de letras, dígitos, espacios, `.`, `_`, `-`.

    Los espacios internos repetidos se reducen a uno.
    """
    texto = " ".join(_texto(valor, "nombre", 256).split())
    if not _RE_ACTOR.fullmatch(texto):
        raise ErrorValidacion(
            "nombre: debe tener entre 2 y 64 caracteres y solo letras, dígitos, espacios, "
            "punto, guion o guion bajo"
        )
    return texto


# --- IOCs ---------------------------------------------------------------------------------


def _ip_publica(texto: str, campo: str) -> str:
    try:
        ip = ipaddress.ip_address(texto)
    except ValueError as e:
        raise ErrorValidacion(f"{campo}: {_extracto(texto)} no es una dirección IP válida") from e
    if not ip.is_global:
        raise ErrorValidacion(
            f"{campo}: {ip} es una IP privada o reservada; no se consulta en fuentes externas"
        )
    return ip.compressed


def validar_ip(valor: object) -> str:
    """IPv4 o IPv6 pública, en forma canónica."""
    return _ip_publica(refang(_texto(valor, "ip", 64)), "ip")


def _es_dominio(texto: str) -> bool:
    if len(texto) > MAX_LARGO_DOMINIO:
        return False
    etiquetas = texto.split(".")
    if len(etiquetas) < 2:
        return False
    *resto, tld = etiquetas
    return bool(_RE_TLD.fullmatch(tld)) and all(_RE_ETIQUETA.fullmatch(e) for e in resto)


def validar_dominio(valor: object) -> str:
    """Dominio en minúsculas y sin punto final. Requiere al menos un punto y un TLD válido."""
    texto = refang(_texto(valor, "dominio", MAX_LARGO_DOMINIO + 1)).lower().removesuffix(".")
    if not _es_dominio(texto):
        raise ErrorValidacion(f"dominio: {_extracto(texto)} no es un nombre de dominio válido")
    return texto


def validar_hash(valor: object) -> tuple[str, TipoHash]:
    """Hash MD5, SHA-1 o SHA-256 en hexadecimal; devuelve (hash en minúsculas, tipo)."""
    texto = _texto(valor, "hash", 64).lower()
    tipo = _LARGOS_HASH.get(len(texto))
    if tipo is None or not _RE_HEX.fullmatch(texto):
        raise ErrorValidacion("hash: debe ser MD5 (32), SHA-1 (40) o SHA-256 (64) en hexadecimal")
    return texto, tipo


def validar_url(valor: object) -> str:
    """URL `http(s)://` con host válido (dominio o IP pública), sin espacios.

    Solo se revierte el *defang*; el resto de la URL se conserva tal cual, porque el
    identificador de VirusTotal depende del texto exacto.
    """
    texto = refang(_texto(valor, "url", MAX_LARGO_URL))
    if any(c.isspace() for c in texto):
        raise ErrorValidacion("url: no puede contener espacios")
    try:
        partes = urlsplit(texto)
        host = partes.hostname
        partes.port  # noqa: B018 - lanza ValueError si el puerto es inválido
    except ValueError as e:
        raise ErrorValidacion(f"url: {_extracto(texto)} no es una URL válida") from e
    if partes.scheme.lower() not in ("http", "https") or not host:
        raise ErrorValidacion("url: debe comenzar con http:// o https:// e incluir un host")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not _es_dominio(host.removesuffix(".")):
            raise ErrorValidacion(f"url: el host {_extracto(host)} no es válido") from None
    else:
        _ip_publica(host, "url")
    return texto


def detectar_tipo_ioc(valor: object) -> TipoIOC:
    """Detecta el tipo de un IOC: IP, hash, URL (con esquema) o dominio, en ese orden."""
    texto = refang(_texto(valor, "valor", MAX_LARGO_URL))
    try:
        ipaddress.ip_address(texto)
        return "ip"
    except ValueError:
        pass
    if len(texto) in _LARGOS_HASH and _RE_HEX.fullmatch(texto.lower()):
        return "hash"
    if re.match(r"[a-z][a-z0-9+.\-]*://", texto, re.IGNORECASE):
        return "url"
    if _es_dominio(texto.lower().removesuffix(".")):
        return "dominio"
    raise ErrorValidacion(
        f"valor: no se reconoce {_extracto(texto)} como IP, dominio, hash (MD5, SHA-1, "
        "SHA-256) ni URL http(s)"
    )


def validar_ioc(valor: object, tipo: str | None = None) -> IOCValidado:
    """Detecta el tipo del IOC, lo valida y lo normaliza.

    Si se indica `tipo`, debe coincidir con el detectado.
    """
    if tipo is not None and tipo not in TIPOS_IOC:
        raise ErrorValidacion(f"tipo: debe ser uno de {', '.join(TIPOS_IOC)}")
    texto = _texto(valor, "valor", MAX_LARGO_URL)
    detectado = detectar_tipo_ioc(texto)
    if tipo is not None and tipo != detectado:
        raise ErrorValidacion(
            f"tipo: se indicó '{tipo}', pero el valor parece de tipo '{detectado}'"
        )
    if detectado == "ip":
        return IOCValidado("ip", validar_ip(texto))
    if detectado == "dominio":
        return IOCValidado("dominio", validar_dominio(texto))
    if detectado == "url":
        return IOCValidado("url", validar_url(texto))
    hash_valor, tipo_hash = validar_hash(texto)
    return IOCValidado("hash", hash_valor, tipo_hash)


# --- Archivos -----------------------------------------------------------------------------


def sanitizar_nombre_archivo(valor: str, por_defecto: str = "informe") -> str:
    """Reduce un texto a `[A-Za-z0-9_-]`, apto como parte de un nombre de archivo.

    Elimina separadores de ruta, puntos y cualquier otro carácter, así que el resultado no
    puede salir del directorio de destino.
    """
    limpio = _RE_NO_SEGURO_ARCHIVO.sub("_", valor).strip("_-")[:MAX_LARGO_ARCHIVO].strip("_-")
    return limpio or por_defecto
