"""*Defang* de IOCs para todo texto destinado a humanos (`hxxp`, `[.]`), para que no queden
clicables ni resolubles por accidente.

Adaptado de `security/defang.py` de mi-agente-cti.
"""

from __future__ import annotations

import re

_RE_URL = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`)\]]+", re.IGNORECASE)
_RE_IPV4 = re.compile(
    r"(?<![\d.\[])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d\[]|\.\d)"
)
_FINALES = ".,;:!?*_"


def defang_host(host: str) -> str:
    """`ejemplo.com` → `ejemplo[.]com`; IPv6 `2001:db8::1` → `2001[:]db8[:][:]1`."""
    return host.replace(":", "[:]") if ":" in host else host.replace(".", "[.]")


def defang_url(url: str) -> str:
    """`https://malo.com/a.php` → `hxxps://malo[.]com/a.php` (solo el host lleva `[.]`)."""
    m = re.match(r"^(?P<esquema>[a-z]+)://(?P<resto>.*)$", url, re.IGNORECASE | re.DOTALL)
    if not m:
        return url.replace(".", "[.]")
    esquema = re.sub(r"^http", "hxxp", m["esquema"], flags=re.IGNORECASE)
    esquema = re.sub(r"^ftp", "fxp", esquema, flags=re.IGNORECASE)
    resto = m["resto"]
    corte = min((i for i in (resto.find(c) for c in "/?#") if i >= 0), default=len(resto))
    autoridad, cola = resto[:corte], resto[corte:]
    usuario, _, host_puerto = autoridad.rpartition("@")
    if host_puerto.startswith("["):  # IPv6 literal: los corchetes ya impiden el clic
        host, puerto = host_puerto, ""
    else:
        host, _, puerto = host_puerto.partition(":")
        host = host.replace(".", "[.]")
        puerto = f":{puerto}" if puerto else ""
    prefijo = f"{usuario}@" if usuario else ""
    return f"{esquema}://{prefijo}{host}{puerto}{cola}"


def defang_ioc(tipo: str, valor: str) -> str:
    """Defang de un IOC normalizado según su tipo. Los hashes no cambian."""
    if tipo == "url":
        return defang_url(valor)
    if tipo in ("ip", "dominio"):
        return defang_host(valor)
    return valor


def defang_texto(texto: str, dominios: tuple[str, ...] = ()) -> str:
    """Defang de URLs e IPv4 en texto libre y, además, de los `dominios` indicados."""

    def _url(m: re.Match[str]) -> str:
        crudo = m.group(0)
        limpio = crudo.rstrip(_FINALES)
        return defang_url(limpio) + crudo[len(limpio) :]

    salida = _RE_URL.sub(_url, texto)
    salida = _RE_IPV4.sub(lambda m: m.group(0).replace(".", "[.]"), salida)
    for dominio in sorted({d for d in dominios if d and "." in d}, key=len, reverse=True):
        patron = re.compile(rf"(?<![\w\-.\[]){re.escape(dominio)}(?![\w\-]|\.\w)", re.IGNORECASE)
        salida = patron.sub(lambda m: defang_host(m.group(0)), salida)
    return salida
