"""Hallazgo 4 (dic-2026): los endpoints mutadores exigen rol admin.

Hasta ahora bastaba cualquier sesión (rol viewer incluido) para crear o
borrar firewalls, tocar reglas del firewall real, bloquear IPs, etc.
"""
from __future__ import annotations

from pathlib import Path
from typing import Iterator
from unittest.mock import patch

import pytest
from starlette.testclient import TestClient

import conftest  # noqa: F401 - añade la raíz del repo al sys.path

from mimosa.core.blocking import BlockManager
from mimosa.core.offenses import OffenseStore
from mimosa.web.app import create_app
from mimosa.web.auth import UserStore
from mimosa.web.config import FirewallConfigStore
from tests.helpers import MemoryFirewall

FIREWALL_PAYLOAD = {
    "name": "fw",
    "type": "opnsense",
    "base_url": None,
    "api_key": None,
    "api_secret": None,
    "enabled": True,
    "verify_ssl": True,
    "timeout": 5,
    "apply_changes": True,
}

RULE_PAYLOAD = {
    "plugin": "*",
    "event_id": "*",
    "severity": "alto",
    "description": "*",
    "min_last_hour": 0,
    "min_total": 0,
    "min_blocks_total": 0,
}

# Todos los endpoints que mutan estado o tocan el firewall y que antes solo
# exigían login. Los IDs inexistentes valen: para el viewer la comprobación de
# rol debe cortar ANTES de resolver nada (403, nunca 404).
MUTADORES = [
    ("POST", "/api/stats/reset", None),
    ("POST", "/api/plugins/portdetector/aliases/sync", None),
    ("PUT", "/api/plugins/proxytrap", {"enabled": False}),
    ("PUT", "/api/plugins/portdetector", {"enabled": False, "rules": []}),
    ("PUT", "/api/plugins/mimosanpm", {"enabled": False}),
    ("PUT", "/api/settings/blocking", {"default_duration_minutes": 60, "sync_interval_seconds": 300}),
    ("PUT", "/api/settings/location", {"lat": 1.0, "lon": 1.0}),
    ("POST", "/api/offenses", {"source_ip": "203.0.113.1", "description": "x"}),
    ("POST", "/api/rules", RULE_PAYLOAD),
    ("PUT", "/api/rules/999", RULE_PAYLOAD),
    ("DELETE", "/api/rules/999", None),
    ("POST", "/api/rules/999/toggle", None),
    ("POST", "/api/rules/reorder", {"rule_ids": [999]}),
    ("POST", "/api/rules/defaults", None),
    ("POST", "/api/ips/203.0.113.1/refresh", None),
    ("POST", "/api/admin/refresh-cloud-ranges", None),
    ("POST", "/api/whitelist", {"cidr": "203.0.113.0/24"}),
    ("DELETE", "/api/whitelist/999", None),
    ("POST", "/api/firewalls", FIREWALL_PAYLOAD),
    ("PUT", "/api/firewalls/no-existe", FIREWALL_PAYLOAD),
    ("DELETE", "/api/firewalls/no-existe", None),
    ("POST", "/api/firewalls/test", FIREWALL_PAYLOAD),
    ("POST", "/api/firewalls/no-existe/flush_states", None),
    ("POST", "/api/firewalls/no-existe/rules/uuid/toggle", None),
    ("DELETE", "/api/firewalls/no-existe/rules/uuid", None),
    ("POST", "/api/firewalls/no-existe/blacklist", {"ip": "203.0.113.1"}),
    ("DELETE", "/api/firewalls/no-existe/blacklist/203.0.113.1", None),
    ("POST", "/api/firewalls/no-existe/blocks", {"ip": "203.0.113.1"}),
    ("DELETE", "/api/firewalls/no-existe/blocks/203.0.113.1", None),
    ("POST", "/api/firewalls/no-existe/setup", None),
]


@pytest.fixture()
def entorno(tmp_path: Path) -> Iterator[dict]:
    db_path = tmp_path / "mimosa.db"
    config_store = FirewallConfigStore(
        db_path=db_path, path=tmp_path / "firewalls.json"
    )
    offense_store = OffenseStore(db_path=db_path)
    # Evita salir a la red al refrescar rangos de cloud.
    offense_store.refresh_cloud_ranges = lambda: {}  # type: ignore[method-assign]
    user_store = UserStore(path=tmp_path / "users.json")  # siembra mimosa/mimosa
    user_store.add_user("lector", "lector123", role="viewer")

    with patch("mimosa.web.app.UserStore", lambda: user_store), patch(
        "mimosa.web.app.build_firewall_gateway", lambda cfg: MemoryFirewall()
    ), patch(
        "mimosa.web.app.check_firewall_status",
        lambda cfg: {"id": cfg.id, "online": True, "message": "ok"},
    ):
        app = create_app(
            offense_store=offense_store,
            block_manager=BlockManager(db_path=db_path),
            config_store=config_store,
            proxytrap_stats_path=tmp_path / "proxytrap.json",
            portdetector_stats_path=tmp_path / "portdetector.json",
        )
        yield {"app": app}


def _client(app, username: str, password: str) -> TestClient:
    client = TestClient(app)
    response = client.post(
        "/api/auth/login", json={"username": username, "password": password}
    )
    assert response.status_code == 200
    return client


def _request(client: TestClient, method: str, url: str, payload):
    kwargs = {}
    if payload is not None:
        kwargs["json"] = payload
    return client.request(method, url, **kwargs)


def test_viewer_recibe_403_en_todos_los_mutadores(entorno: dict) -> None:
    client = _client(entorno["app"], "lector", "lector123")
    fallos = []
    for method, url, payload in MUTADORES:
        response = _request(client, method, url, payload)
        if response.status_code != 403:
            fallos.append(f"{method} {url} -> {response.status_code}")
    assert not fallos, "Mutadores accesibles para viewer: " + "; ".join(fallos)


def test_admin_sigue_pasando_el_control_de_rol(entorno: dict) -> None:
    client = _client(entorno["app"], "mimosa", "mimosa")
    fallos = []
    for method, url, payload in MUTADORES:
        response = _request(client, method, url, payload)
        # Puede dar 404/400/501... por IDs inexistentes, pero nunca 401/403.
        if response.status_code in (401, 403):
            fallos.append(f"{method} {url} -> {response.status_code}")
    assert not fallos, "Mutadores vetados para admin: " + "; ".join(fallos)


def test_sin_sesion_sigue_dando_401(entorno: dict) -> None:
    client = TestClient(entorno["app"])
    response = client.post("/api/stats/reset")
    assert response.status_code == 401
