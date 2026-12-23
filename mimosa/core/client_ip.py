"""Extracción segura de la IP de cliente detrás de un proxy inverso.

Los escáneres envían cabeceras ``X-Forwarded-For`` falsificadas (p. ej.
``127.0.0.1``) para ocultar su IP o provocar bloqueos de IPs arbitrarias.
El proxy inverso (NPM/nginx) añade la IP real del cliente al FINAL de la
cadena, así que el único salto fiable es el último; todo lo anterior es
contenido controlado por el cliente.

Además de validar el formato, las cabeceras solo se tienen en cuenta si la
petición llega desde un proxy de confianza: la IP del peer del socket debe
estar en ``MIMOSA_TRUSTED_PROXIES`` (lista de IPs/CIDRs separados por comas;
por defecto solo ``127.0.0.1`` y ``::1``). Si el peer no es de confianza, la
identidad del cliente es la IP del socket y las cabeceras se ignoran: así
nadie que alcance los puertos de Mimosa sin pasar por el proxy puede
suplantar la IP de un tercero.

Cada candidato se valida como dirección IP real antes de devolverse: así un
valor inyectado (p. ej. ``<script>`` en ``X-Real-IP``) nunca alcanza los
sumideros que usan esta identidad (SQL de bloqueo, alias del firewall, HTML
del formulario de desbloqueo).
"""
from __future__ import annotations

import ipaddress
import os
from functools import lru_cache
from typing import Iterator, Optional, Tuple

__all__ = ["resolve_client_ip", "is_trusted_proxy", "TRUSTED_PROXIES_ENV"]

TRUSTED_PROXIES_ENV = "MIMOSA_TRUSTED_PROXIES"
DEFAULT_TRUSTED_PROXIES = "127.0.0.1,::1"


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


@lru_cache(maxsize=16)
def _parse_networks(raw: str) -> Tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    networks = []
    for chunk in raw.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        try:
            networks.append(ipaddress.ip_network(chunk, strict=False))
        except ValueError:
            continue
    return tuple(networks)


def is_trusted_proxy(peer_ip: str, trusted_proxies: Optional[str] = None) -> bool:
    """Indica si ``peer_ip`` está en la lista de proxies de confianza.

    ``trusted_proxies`` es la lista cruda (IPs/CIDRs separados por comas); si
    no se pasa, se lee de ``MIMOSA_TRUSTED_PROXIES`` con ``127.0.0.1,::1``
    como valor por defecto.
    """

    try:
        addr = ipaddress.ip_address((peer_ip or "").strip())
    except ValueError:
        return False
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    if trusted_proxies is None:
        trusted_proxies = os.environ.get(TRUSTED_PROXIES_ENV) or DEFAULT_TRUSTED_PROXIES
    for network in _parse_networks(trusted_proxies):
        if addr.version == network.version and addr in network:
            return True
    return False


def _candidates(
    forwarded_for: Optional[str],
    forwarded: Optional[str],
    real_ip: Optional[str],
) -> Iterator[str]:
    """Genera candidatos de IP en orden de fiabilidad decreciente."""

    if real_ip and real_ip.strip():
        yield real_ip.strip()

    if forwarded_for:
        hops = [hop.strip() for hop in forwarded_for.split(",") if hop.strip()]
        if hops:
            yield hops[-1]

    if forwarded:
        for element in forwarded.split(","):
            for part in element.split(";"):
                segment = part.strip()
                if segment.lower().startswith("for="):
                    yield segment.split("=", 1)[1].strip(" \"[]")


def resolve_client_ip(
    *,
    forwarded_for: Optional[str] = None,
    forwarded: Optional[str] = None,
    real_ip: Optional[str] = None,
    fallback: str = "desconocido",
    peer_ip: Optional[str] = None,
    trusted_proxies: Optional[str] = None,
) -> str:
    """Devuelve la IP de cliente más fiable y válida disponible.

    Las cabeceras de proxy solo se consultan si ``peer_ip`` (la IP del peer
    del socket) es un proxy de confianza; en ese caso prioriza ``X-Real-IP``
    (la escribe el proxy y no acumula saltos), después el último salto de
    ``X-Forwarded-For`` / ``Forwarded``, descartando candidatos que no sean
    direcciones IP válidas. Si el peer no es de confianza (o no se conoce),
    la identidad es la propia ``peer_ip``; en último término, ``fallback``.
    """

    peer = (peer_ip or "").strip()
    if peer and is_trusted_proxy(peer, trusted_proxies):
        for candidate in _candidates(forwarded_for, forwarded, real_ip):
            if _is_ip(candidate):
                return candidate

    if _is_ip(peer):
        return peer

    return fallback
