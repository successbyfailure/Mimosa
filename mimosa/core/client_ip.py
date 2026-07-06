"""Extracción segura de la IP de cliente detrás de un proxy inverso.

Los escáneres envían cabeceras ``X-Forwarded-For`` falsificadas (p. ej.
``127.0.0.1``) para ocultar su IP o provocar bloqueos de IPs arbitrarias.
El proxy inverso (NPM/nginx) añade la IP real del cliente al FINAL de la
cadena, así que el único salto fiable es el último; todo lo anterior es
contenido controlado por el cliente.

Además, cada candidato se valida como dirección IP real antes de
devolverse: así un valor inyectado (p. ej. ``<script>`` en ``X-Real-IP``)
nunca alcanza los sumideros que usan esta identidad (SQL de bloqueo,
alias del firewall, HTML del formulario de desbloqueo).
"""
from __future__ import annotations

import ipaddress
from typing import Iterator, Optional

__all__ = ["resolve_client_ip"]


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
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
) -> str:
    """Devuelve la IP de cliente más fiable y válida disponible.

    Prioriza ``X-Real-IP`` (la escribe el proxy y no acumula saltos),
    después el último salto de ``X-Forwarded-For`` / ``Forwarded``. Descarta
    cualquier candidato que no sea una dirección IP válida y cae al socket
    (``fallback``) si ninguno lo es.
    """

    for candidate in _candidates(forwarded_for, forwarded, real_ip):
        if _is_ip(candidate):
            return candidate

    return fallback
