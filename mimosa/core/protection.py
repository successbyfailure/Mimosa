"""Protección de IPs propias frente a bloqueos.

Dos piezas que usan el resto de módulos para no bloquear nunca una IP
propia (tarea operacion#11):

- ``DnsWhitelistCache``: resuelve entradas de dominio de la lista blanca a
  sus direcciones IPv4/IPv6 con caché de TTL corto (la IP pública puede ser
  dinámica) y segura entre hilos. Cuando una entrada caduca se devuelve el
  último resultado bueno y la resolución se repite en un hilo aparte: un DNS
  lento o caído no puede colgar la ruta de ofensas ni el sync del firewall.
- ``is_infrastructure_ip``: IPs de la propia infraestructura que deben estar
  protegidas aunque no figuren en la lista blanca: loopback, ``MIMOSA_IP`` y
  los proxies de confianza de ``MIMOSA_TRUSTED_PROXIES``.
"""
from __future__ import annotations

import ipaddress
import logging
import os
import socket
import threading
import time
from typing import Callable, Dict, FrozenSet, Iterable, Optional, Union

from mimosa.core.client_ip import is_trusted_proxy

logger = logging.getLogger(__name__)

__all__ = [
    "DEFAULT_DNS_TTL_SECONDS",
    "DnsWhitelistCache",
    "is_infrastructure_ip",
]

DEFAULT_DNS_TTL_SECONDS = 300

Address = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
Resolver = Callable[[str], Iterable[object]]


def _default_resolver(hostname: str) -> Iterable[str]:
    return [info[4][0] for info in socket.getaddrinfo(hostname, None)]


def _normalize_addresses(values: Iterable[object]) -> FrozenSet[Address]:
    addresses: set[Address] = set()
    for value in values:
        if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
            addresses.add(value)
            continue
        try:
            addresses.add(ipaddress.ip_address(str(value).strip()))
        except ValueError:
            continue
    return frozenset(addresses)


class _CacheEntry:
    __slots__ = ("addresses", "resolved_at", "refreshing")

    def __init__(self, addresses: FrozenSet[Address], resolved_at: float) -> None:
        self.addresses = addresses
        self.resolved_at = resolved_at
        self.refreshing = False


class DnsWhitelistCache:
    """Caché TTL de resoluciones DNS de entradas de dominio de la whitelist.

    - La primera consulta de un dominio resuelve en línea (no hay último
      resultado bueno que devolver).
    - Con la entrada caducada se devuelve el valor cacheado y se refresca en
      segundo plano (``background_refresh=False`` lo hace en línea, útil en
      tests).
    - Si la resolución falla o no devuelve direcciones, se conserva el último
      resultado bueno y se renueva su TTL para no insistir en cada llamada.
    """

    def __init__(
        self,
        ttl_seconds: float = DEFAULT_DNS_TTL_SECONDS,
        *,
        resolver: Optional[Resolver] = None,
        clock: Callable[[], float] = time.monotonic,
        background_refresh: bool = True,
    ) -> None:
        self._ttl = ttl_seconds
        self._resolver = resolver or _default_resolver
        self._clock = clock
        self._background_refresh = background_refresh
        self._lock = threading.Lock()
        self._cache: Dict[str, _CacheEntry] = {}
        # Último hilo de refresco por dominio, para poder esperarlo en tests.
        self._refreshers: Dict[str, threading.Thread] = {}

    @staticmethod
    def _key(hostname: str) -> str:
        return (hostname or "").strip().lower()

    def addresses_for(self, hostname: str) -> FrozenSet[Address]:
        """Direcciones a las que resuelve ``hostname`` según la caché."""

        key = self._key(hostname)
        if not key:
            return frozenset()
        now = self._clock()
        with self._lock:
            entry = self._cache.get(key)
            if entry is not None:
                if now - entry.resolved_at < self._ttl:
                    return entry.addresses
                if entry.refreshing:
                    return entry.addresses
                entry.refreshing = True
        if entry is None:
            return self._refresh(key)
        if not self._background_refresh:
            return self._refresh(key)
        thread = threading.Thread(
            target=self._refresh,
            args=(key,),
            name=f"dns-whitelist-{key}",
            daemon=True,
        )
        self._refreshers[key] = thread
        thread.start()
        return entry.addresses

    def _refresh(self, key: str) -> FrozenSet[Address]:
        addresses: Optional[FrozenSet[Address]] = None
        error: Optional[Exception] = None
        try:
            addresses = _normalize_addresses(self._resolver(key))
        except Exception as exc:  # gaierror/herror y resolvers inyectados
            error = exc
        if not addresses:
            with self._lock:
                entry = self._cache.get(key)
                if entry is not None:
                    stale = entry.addresses
                    entry.resolved_at = self._clock()
                    entry.refreshing = False
                else:
                    stale = frozenset()
                    self._cache[key] = _CacheEntry(stale, self._clock())
            logger.warning(
                "No se pudo resolver la entrada de whitelist %s "
                "(se conserva el último resultado: %d direcciones): %s",
                key,
                len(stale),
                error if error is not None else "sin direcciones",
            )
            return stale
        with self._lock:
            self._cache[key] = _CacheEntry(addresses, self._clock())
        return addresses

    def wait_for_refresh(self, hostname: str, timeout: Optional[float] = None) -> None:
        """Espera al refresco en segundo plano de un dominio (para tests)."""

        thread = self._refreshers.get(self._key(hostname))
        if thread is not None:
            thread.join(timeout)

    def invalidate(self, hostname: Optional[str] = None) -> None:
        """Olvida resoluciones cacheadas (todas o la de un dominio)."""

        with self._lock:
            if hostname is None:
                self._cache.clear()
            else:
                self._cache.pop(self._key(hostname), None)


def is_infrastructure_ip(
    ip: str,
    *,
    mimosa_ip: Optional[str] = None,
    trusted_proxies: Optional[str] = None,
) -> bool:
    """Indica si ``ip`` es parte de la propia infraestructura de Mimosa.

    Protege loopback, la IP de ``MIMOSA_IP`` y los proxies de confianza de
    ``MIMOSA_TRUSTED_PROXIES`` aunque no estén en la lista blanca. Los
    parámetros opcionales permiten inyectar los valores en tests; por defecto
    se leen del entorno.
    """

    try:
        address = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return False
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        address = mapped
    if address.is_loopback:
        return True
    if mimosa_ip is None:
        mimosa_ip = os.getenv("MIMOSA_IP", "")
    mimosa_ip = (mimosa_ip or "").strip()
    if mimosa_ip:
        try:
            if address == ipaddress.ip_address(mimosa_ip):
                return True
        except ValueError:
            pass
    return is_trusted_proxy(str(address), trusted_proxies)
