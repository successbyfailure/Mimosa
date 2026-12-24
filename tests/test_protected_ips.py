"""Tests de operacion#11: las IPs propias o en whitelist nunca se bloquean.

Cubren la resolución de dominios de la whitelist (con caché TTL y DNS
simulado, sin red real), la protección de la infraestructura propia, la
ofensa registrada sin bloqueo, el levantamiento de bloqueos automáticos
previos en el sync y el fail-safe ante errores de comprobación.
"""
from __future__ import annotations

import ipaddress
import logging
import socket
import threading
import time
from pathlib import Path

import pytest

from mimosa.core import rules as rules_module
from mimosa.core.blocking import BlockManager
from mimosa.core.offenses import OffenseStore
from mimosa.core.protection import DnsWhitelistCache, is_infrastructure_ip
from mimosa.core.rules import OffenseEvent, RuleManager
from tests.helpers import MemoryFirewall


@pytest.fixture(autouse=True)
def _aislar_estado(monkeypatch):
    """Sin IPs de infraestructura heredadas del entorno y sin rate-limit previo."""

    monkeypatch.delenv("MIMOSA_IP", raising=False)
    monkeypatch.delenv("MIMOSA_TRUSTED_PROXIES", raising=False)
    warned = getattr(rules_module, "_protected_warned_at", {})
    warned.clear()
    yield
    warned.clear()


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class CountingResolver:
    """Resolver DNS simulado que cuenta llamadas y puede fallar."""

    def __init__(self, results: list[str]) -> None:
        self.results = list(results)
        self.calls = 0
        self.fail = False

    def __call__(self, hostname: str) -> list[str]:
        self.calls += 1
        if self.fail:
            raise socket.gaierror(socket.EAI_AGAIN, "DNS caído (simulado)")
        return list(self.results)


def _store_with_domain(
    tmp_path: Path, resolver, domain: str = "mksmad.org"
) -> OffenseStore:
    store = OffenseStore(db_path=tmp_path / "mimosa.db")
    store._dns_cache = DnsWhitelistCache(resolver=resolver, background_refresh=False)
    store.add_whitelist(domain)
    return store


# --- Whitelist por dominio ------------------------------------------------


def test_whitelist_por_dominio_cubre_sus_direcciones(tmp_path):
    resolver = CountingResolver(["203.0.113.7", "2001:db8::7"])
    store = _store_with_domain(tmp_path, resolver)

    assert store.is_whitelisted("203.0.113.7") is True
    assert store.is_whitelisted("2001:db8::7") is True
    assert store.is_whitelisted("198.51.100.9") is False
    # Las entradas IP/CIDR siguen funcionando junto a los dominios
    store.add_whitelist("192.0.2.0/24")
    assert store.is_whitelisted("192.0.2.33") is True


def test_cache_dns_respeta_ttl(tmp_path):
    clock = FakeClock()
    resolver = CountingResolver(["203.0.113.7"])
    cache = DnsWhitelistCache(
        ttl_seconds=300, resolver=resolver, clock=clock, background_refresh=False
    )

    primera = cache.addresses_for("mksmad.org")
    assert ipaddress.ip_address("203.0.113.7") in primera
    cache.addresses_for("mksmad.org")
    cache.addresses_for("mksmad.org")
    assert resolver.calls == 1  # dentro del TTL no se vuelve a resolver

    clock.advance(301)
    resolver.results = ["203.0.113.8"]  # la IP pública es dinámica
    refrescada = cache.addresses_for("mksmad.org")
    assert resolver.calls == 2
    assert ipaddress.ip_address("203.0.113.8") in refrescada
    assert ipaddress.ip_address("203.0.113.7") not in refrescada


def test_fallo_de_dns_conserva_ultimo_resultado_bueno(tmp_path):
    clock = FakeClock()
    resolver = CountingResolver(["203.0.113.7"])
    cache = DnsWhitelistCache(
        ttl_seconds=300, resolver=resolver, clock=clock, background_refresh=False
    )

    assert ipaddress.ip_address("203.0.113.7") in cache.addresses_for("mksmad.org")

    resolver.fail = True
    clock.advance(301)
    tras_fallo = cache.addresses_for("mksmad.org")
    assert ipaddress.ip_address("203.0.113.7") in tras_fallo
    assert resolver.calls == 2
    # El fallo renueva el TTL: no se insiste en cada llamada con el DNS caído
    cache.addresses_for("mksmad.org")
    assert resolver.calls == 2


def test_refresco_en_segundo_plano_no_bloquea_al_llamante():
    clock = FakeClock()
    dns_lento = threading.Event()
    calls: list[str] = []

    def resolver(hostname: str) -> list[str]:
        calls.append(hostname)
        if len(calls) > 1:
            dns_lento.wait(5)
            return ["203.0.113.9"]
        return ["203.0.113.7"]

    cache = DnsWhitelistCache(ttl_seconds=10, resolver=resolver, clock=clock)
    cache.addresses_for("mksmad.org")
    clock.advance(11)

    inicio = time.monotonic()
    caducada = cache.addresses_for("mksmad.org")
    assert time.monotonic() - inicio < 1.0  # devuelve lo cacheado sin esperar
    assert ipaddress.ip_address("203.0.113.7") in caducada

    dns_lento.set()
    cache.wait_for_refresh("mksmad.org", timeout=5)
    assert ipaddress.ip_address("203.0.113.9") in cache.addresses_for("mksmad.org")


def test_alta_y_baja_de_whitelist_invalidan_la_cache(tmp_path):
    resolver = CountingResolver(["203.0.113.7"])
    store = _store_with_domain(tmp_path, resolver)
    assert store.is_whitelisted("203.0.113.7") is True

    entrada = next(
        e for e in store.list_whitelist() if e.cidr == "mksmad.org"
    )
    resolver.results = ["203.0.113.8"]
    store.delete_whitelist(entrada.id)
    assert store.is_whitelisted("203.0.113.7") is False

    # Al volver a añadirla no puede quedar la resolución antigua
    store.add_whitelist("mksmad.org")
    assert store.is_whitelisted("203.0.113.8") is True
    assert store.is_whitelisted("203.0.113.7") is False


# --- Infraestructura propia -----------------------------------------------


def test_infraestructura_loopback_mimosa_ip_y_proxies(monkeypatch):
    monkeypatch.setenv("MIMOSA_IP", "10.0.8.148")
    monkeypatch.setenv("MIMOSA_TRUSTED_PROXIES", "10.0.0.2, 192.0.2.0/29")

    assert is_infrastructure_ip("127.0.0.1") is True
    assert is_infrastructure_ip("::1") is True
    assert is_infrastructure_ip("10.0.8.148") is True
    assert is_infrastructure_ip("10.0.0.2") is True  # proxy inverso
    assert is_infrastructure_ip("192.0.2.3") is True
    assert is_infrastructure_ip("203.0.113.5") is False
    assert is_infrastructure_ip("no-es-ip") is False


def test_should_sync_protege_al_proxy_sin_whitelist(tmp_path, monkeypatch):
    monkeypatch.setenv("MIMOSA_TRUSTED_PROXIES", "10.0.0.2")
    manager = BlockManager(db_path=tmp_path / "mimosa.db")

    manager.add("10.0.0.2", "falso positivo", source="telegram")
    assert manager.should_sync("10.0.0.2") is False
    assert manager.should_sync("203.0.113.5") is True


# --- Ofensas de IPs protegidas --------------------------------------------


def _manager_con_dominio(tmp_path, resolver):
    store = _store_with_domain(tmp_path, resolver)
    block_manager = BlockManager(
        db_path=store.db_path, whitelist_checker=store.is_whitelisted
    )
    firewall = MemoryFirewall()
    return store, block_manager, firewall


def test_ofensa_de_ip_protegida_se_registra_sin_bloqueo(tmp_path, caplog):
    resolver = CountingResolver(["203.0.113.10"])
    store, block_manager, firewall = _manager_con_dominio(tmp_path, resolver)
    manager = RuleManager(store, block_manager, firewall)

    event = OffenseEvent(
        source_ip="203.0.113.10",
        plugin="proxytrap",
        event_id="generic",
        severity="alto",
        description="ofensa de IP propia",
    )
    with caplog.at_level(logging.WARNING, logger="mimosa.core.rules"):
        for _ in range(3):
            store.record(
                source_ip=event.source_ip,
                description=event.description,
                severity=event.severity,
            )
            assert manager.process_offense(event) is None

    # La ofensa queda guardada; no hay bloqueo local ni en el firewall
    assert store.count_by_ip("203.0.113.10") == 3
    assert block_manager.list() == []
    assert firewall.list_blocks() == []

    # Aviso con IP, plugin y evento, sin inundar el log (uno por IP y ventana)
    avisos = [
        r for r in caplog.records if "protegida" in r.getMessage()
    ]
    assert len(avisos) == 1
    assert "203.0.113.10" in avisos[0].getMessage()
    assert "proxytrap" in avisos[0].getMessage()
    assert "generic" in avisos[0].getMessage()


# --- Sync: levantar bloqueos previos ----------------------------------------


def test_sync_levanta_bloqueo_automatico_de_ip_protegida(tmp_path):
    resolver = CountingResolver(["203.0.113.20"])
    store = OffenseStore(db_path=tmp_path / "mimosa.db")
    store._dns_cache = DnsWhitelistCache(resolver=resolver, background_refresh=False)
    block_manager = BlockManager(
        db_path=store.db_path, whitelist_checker=store.is_whitelisted
    )
    firewall = MemoryFirewall()

    # Bloqueo automático previo, ya sincronizado con el firewall
    block_manager.add("203.0.113.20", "regla", source="rule:any/generic")
    firewall.block_ip("203.0.113.20", "regla")

    # Después se añade el dominio que resuelve a esa IP
    store.add_whitelist("mksmad.org")

    result = block_manager.sync_with_firewall(firewall, force=True)

    assert "203.0.113.20" in result["removed"]
    assert firewall.list_blocks() == []  # fuera del alias temporal
    assert block_manager.get_active_block("203.0.113.20") is None  # memoria
    fresh = BlockManager(db_path=store.db_path)
    assert fresh.get_active_block("203.0.113.20") is None  # inactivo en BD


def test_sync_no_levanta_bloqueos_manuales_de_ip_protegida(tmp_path):
    resolver = CountingResolver(["203.0.113.21"])
    store = OffenseStore(db_path=tmp_path / "mimosa.db")
    store._dns_cache = DnsWhitelistCache(resolver=resolver, background_refresh=False)
    block_manager = BlockManager(
        db_path=store.db_path, whitelist_checker=store.is_whitelisted
    )
    firewall = MemoryFirewall()

    block_manager.add("203.0.113.21", "bloqueo manual", source="manual")
    firewall.block_ip("203.0.113.21", "bloqueo manual")
    store.add_whitelist("mksmad.org")

    result = block_manager.sync_with_firewall(firewall, force=True)

    # Se retira del alias (nunca debe estar en el firewall) pero el bloqueo
    # manual sigue activo en BD y memoria: no se levanta solo.
    assert firewall.list_blocks() == []
    assert "203.0.113.21" in result["removed"]
    assert block_manager.get_active_block("203.0.113.21") is not None


def test_error_de_whitelist_no_levanta_ningun_bloqueo(tmp_path):
    block_manager = BlockManager(db_path=tmp_path / "mimosa.db")

    def rota(ip: str) -> bool:
        raise RuntimeError("whitelist rota (simulado)")

    block_manager.set_whitelist_checker(rota)
    block_manager.add("203.0.113.30", "regla", source="rule:any/generic")
    firewall = MemoryFirewall()
    firewall.block_ip("203.0.113.30", "regla")

    result = block_manager.sync_with_firewall(firewall, force=True)

    # Fail-safe: ni se añade ni se retira nada; el bloqueo sigue en pie
    assert firewall.list_blocks() == ["203.0.113.30"]
    assert result["added"] == []
    assert result["removed"] == []
    assert block_manager.get_active_block("203.0.113.30") is not None


def test_error_de_whitelist_crea_bloqueo_solo_en_bd(tmp_path):
    """Una ofensa con la whitelist rota bloquea solo en BD (comportamiento
    previo conservado): el firewall no se toca pero no se pierde el bloqueo."""

    store = OffenseStore(db_path=tmp_path / "mimosa.db")
    block_manager = BlockManager(db_path=store.db_path)

    def rota(ip: str) -> bool:
        raise RuntimeError("whitelist rota (simulado)")

    block_manager.set_whitelist_checker(rota)
    firewall = MemoryFirewall()
    manager = RuleManager(store, block_manager, firewall)

    event = OffenseEvent(
        source_ip="203.0.113.31",
        plugin="any",
        event_id="generic",
        severity="alto",
        description="ofensa con whitelist rota",
    )
    store.record(
        source_ip=event.source_ip,
        description=event.description,
        severity=event.severity,
    )
    entry = manager.process_offense(event)

    assert entry is not None
    assert block_manager.get_active_block("203.0.113.31") is not None
    assert firewall.list_blocks() == []
