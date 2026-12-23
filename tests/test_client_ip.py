"""Hallazgo 1 (dic-2026): las cabeceras de proxy solo se aceptan del proxy de confianza.

Sin esta comprobación, cualquiera que alcance los puertos de Mimosa sin pasar
por NPM puede suplantar la IP con `X-Forwarded-For`/`X-Real-IP` y provocar
bloqueos de terceros.
"""
from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest
from starlette.testclient import TestClient

import conftest  # noqa: F401 - añade la raíz del repo al sys.path

from mimosa.core.client_ip import resolve_client_ip
from mimosa.core.proxytrap import ProxyTrapService


# ------------------------- resolve_client_ip -------------------------


def test_peer_no_confiable_ignora_cabeceras() -> None:
    ip = resolve_client_ip(
        forwarded_for="1.2.3.4",
        real_ip="5.6.7.8",
        peer_ip="203.0.113.9",
    )
    assert ip == "203.0.113.9"


def test_peer_localhost_confiable_por_defecto() -> None:
    assert resolve_client_ip(real_ip="5.6.7.8", peer_ip="127.0.0.1") == "5.6.7.8"
    assert resolve_client_ip(real_ip="5.6.7.8", peer_ip="::1") == "5.6.7.8"


def test_trusted_proxies_por_entorno(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MIMOSA_TRUSTED_PROXIES", "10.0.0.0/24, 192.0.2.7")
    assert resolve_client_ip(real_ip="5.6.7.8", peer_ip="10.0.0.42") == "5.6.7.8"
    assert resolve_client_ip(real_ip="5.6.7.8", peer_ip="192.0.2.7") == "5.6.7.8"
    # Fuera de la lista se usa la IP del socket, no la cabecera.
    assert resolve_client_ip(real_ip="5.6.7.8", peer_ip="10.0.1.42") == "10.0.1.42"
    # Definir la variable sustituye el valor por defecto (localhost incluido).
    assert resolve_client_ip(real_ip="5.6.7.8", peer_ip="127.0.0.1") == "127.0.0.1"


def test_sin_peer_no_se_usan_cabeceras() -> None:
    ip = resolve_client_ip(forwarded_for="1.2.3.4", fallback="desconocido")
    assert ip == "desconocido"


def test_peer_confiable_con_cabecera_invalida_cae_al_peer() -> None:
    assert resolve_client_ip(real_ip="<script>", peer_ip="127.0.0.1") == "127.0.0.1"


def test_peer_confiable_ipv4_mapeado_en_ipv6() -> None:
    assert resolve_client_ip(real_ip="5.6.7.8", peer_ip="::ffff:127.0.0.1") == "5.6.7.8"


# ------------------------------ proxytrap ------------------------------


def _make_handler(peer_ip: str, headers: dict[str, str]):
    service = ProxyTrapService.__new__(ProxyTrapService)
    handler_cls = ProxyTrapService._build_handler(service)
    handler = handler_cls.__new__(handler_cls)
    handler.headers = headers
    handler.client_address = (peer_ip, 12345)
    return handler


def test_proxytrap_peer_no_confiable_usa_ip_del_socket() -> None:
    handler = _make_handler("203.0.113.9", {"X-Forwarded-For": "1.2.3.4"})
    assert handler._extract_ip() == "203.0.113.9"


def test_proxytrap_peer_confiable_usa_cabecera() -> None:
    handler = _make_handler("127.0.0.1", {"X-Forwarded-For": "1.2.3.4"})
    assert handler._extract_ip() == "1.2.3.4"


# ------------------------------- app web -------------------------------


def _build_app(tmp_path: Path):
    from mimosa.core.blocking import BlockManager
    from mimosa.core.offenses import OffenseStore
    from mimosa.web.app import create_app
    from mimosa.web.auth import UserStore

    offense_store = OffenseStore(db_path=tmp_path / "mimosa.db")
    user_store = UserStore(path=tmp_path / "users.json")
    with patch("mimosa.web.app.UserStore", lambda: user_store):
        app = create_app(
            offense_store=offense_store,
            block_manager=BlockManager(db_path=offense_store.db_path),
            proxytrap_stats_path=tmp_path / "proxytrap.json",
            portdetector_stats_path=tmp_path / "portdetector.json",
        )
    return app


def test_unblock_ignora_cabeceras_de_peer_no_confiable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MIMOSA_UNBLOCK_SECRET", "clave-de-prueba")
    monkeypatch.delenv("MIMOSA_UNBLOCK_PORT", raising=False)
    app = _build_app(tmp_path)
    client = TestClient(app, client=("203.0.113.9", 50000))
    response = client.get(
        "/api/public/unblock",
        headers={"X-Forwarded-For": "9.9.9.9", "X-Real-IP": "9.9.9.9"},
    )
    assert response.status_code == 200
    assert "9.9.9.9" not in response.text
    assert "203.0.113.9" in response.text


def test_unblock_acepta_cabeceras_del_proxy_de_confianza(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MIMOSA_UNBLOCK_SECRET", "clave-de-prueba")
    monkeypatch.delenv("MIMOSA_UNBLOCK_PORT", raising=False)
    app = _build_app(tmp_path)
    client = TestClient(app, client=("127.0.0.1", 50000))
    response = client.get(
        "/api/public/unblock",
        headers={"X-Real-IP": "9.9.9.9"},
    )
    assert response.status_code == 200
    assert "9.9.9.9" in response.text
