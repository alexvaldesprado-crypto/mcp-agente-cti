"""Objetos compartidos por las tools durante la vida del servidor (caché, limitadores, índices)."""

from __future__ import annotations

from dataclasses import dataclass, field

from mcp_agente_cti.cache import CacheDisco
from mcp_agente_cti.config import Config
from mcp_agente_cti.sources import abusech, abuseipdb, nvd, virustotal
from mcp_agente_cti.sources.attck import AlmacenATTCK
from mcp_agente_cti.sources.http import LimitadorRitmo


@dataclass
class Dependencias:
    config: Config
    cache: CacheDisco
    limitador_nvd: LimitadorRitmo = field(default_factory=lambda: LimitadorRitmo(0))
    limitador_vt: LimitadorRitmo = field(default_factory=lambda: LimitadorRitmo(0))
    limitador_abusech: LimitadorRitmo = field(default_factory=lambda: LimitadorRitmo(0))
    limitador_abuseipdb: LimitadorRitmo = field(default_factory=lambda: LimitadorRitmo(0))
    attck: AlmacenATTCK = field(init=False)

    def __post_init__(self) -> None:
        self.attck = AlmacenATTCK(self.cache)

    @classmethod
    def desde_config(cls, config: Config) -> Dependencias:
        return cls(
            config=config,
            cache=CacheDisco(config.cache_dir),
            limitador_nvd=LimitadorRitmo(nvd.intervalo_s(bool(config.nvd_api_key))),
            limitador_vt=LimitadorRitmo(virustotal.INTERVALO_S),
            limitador_abusech=LimitadorRitmo(abusech.INTERVALO_S),
            limitador_abuseipdb=LimitadorRitmo(abuseipdb.INTERVALO_S),
        )
