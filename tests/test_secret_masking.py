"""Hallazgo 3 (dic-2026): la API no debe devolver secretos en claro.

`GET /api/firewalls` devolvía `api_key`/`api_secret` del firewall y
`GET /api/plugins` el `shared_secret` de MimosaNPM a cualquier usuario
logueado. Se enmascaran como el token de Home Assistant, y el backend
conserva el valor almacenado cuando recibe la máscara de vuelta.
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
from mimosa.core.plugins import MimosaNpmConfig, PluginConfigStore
from mimosa.web.app import create_app
from mimosa.web.auth import UserStore
from mimosa.web.config import FirewallConfigStore
from tests.helpers import MemoryFirewall

API_KEY = "clave-api-muy-secreta-1234567890"
API_SECRET = "secreto-api-muy-largo-0987654321"
NPM_SECRET = "secreto-compartido-mimosanpm-abcdef123456"

FIREWALL_PAYLOAD = {
    "name": "pfsense-prueba",
    "type": "pfsense",
    "base_url": "https://firewall.invalid",
    "api_key": API_KEY,
    "api_secret": API_SECRET,
    "enabled": True,
    "verify_ssl": False,
    "timeout": 5,
    "apply_changes": True,
}


@pytest.fixture()
def entorno(tmp_path: Path) -> Iterator[dict]:
    db_path = tmp_path / "mimosa.db"
    config_store = FirewallConfigStore(
        db_path=db_path, path=tmp_path / "firewalls.json"
    )
    offense_store = OffenseStore(db_path=db_path)
    plugin_store = PluginConfigStore(db_path=db_path)
    plugin_store.update_mimosanpm(
        MimosaNpmConfig(enabled=True, shared_secret=NPM_SECRET)
    )
    user_store = UserStore(path=tmp_path / "users.json")  # siembra mimosa/mimosa
    statuses: list = []

    def _fake_status(config):
        statuses.append(config)
        return {"id": config.id, "online": True, "message": "ok"}

    with patch("mimosa.web.app.UserStore", lambda: user_store), patch(
        "mimosa.web.app.build_firewall_gateway", lambda cfg: MemoryFirewall()
    ), patch("mimosa.web.app.check_firewall_status", _fake_status):
        app = create_app(
            offense_store=offense_store,
            block_manager=BlockManager(db_path=db_path),
            config_store=config_store,
            proxytrap_stats_path=tmp_path / "proxytrap.json",
            portdetector_stats_path=tmp_path / "portdetector.json",
        )
        client = TestClient(app)
        login = client.post(
            "/api/auth/login", json={"username": "mimosa", "password": "mimosa"}
        )
        assert login.status_code == 200
        yield {
            "client": client,
            "config_store": config_store,
            "db_path": db_path,
            "statuses": statuses,
        }


def _create_firewall(client: TestClient) -> dict:
    response = client.post("/api/firewalls", json=FIREWALL_PAYLOAD)
    assert response.status_code == 201
    return response.json()


def test_listado_de_firewalls_no_devuelve_secretos(entorno: dict) -> None:
    client = entorno["client"]
    created = _create_firewall(client)
    # Ni la respuesta de creación ni el listado llevan los secretos en claro.
    assert created["api_key"] != API_KEY
    assert created["api_secret"] != API_SECRET

    response = client.get("/api/firewalls")
    assert response.status_code == 200
    assert API_KEY not in response.text
    assert API_SECRET not in response.text
    entry = response.json()[0]
    assert entry["api_key"] and entry["api_key"] != API_KEY
    # El valor real sigue almacenado.
    stored = entorno["config_store"].get(entry["id"])
    assert stored.api_key == API_KEY
    assert stored.api_secret == API_SECRET


def test_put_con_mascara_conserva_secretos(entorno: dict) -> None:
    client = entorno["client"]
    created = _create_firewall(client)
    listado = client.get("/api/firewalls").json()
    entry = listado[0]

    payload = dict(FIREWALL_PAYLOAD)
    payload["name"] = "pfsense-renombrado"
    payload["api_key"] = entry["api_key"]  # máscara tal cual la dio el GET
    payload["api_secret"] = entry["api_secret"]
    response = client.put(f"/api/firewalls/{created['id']}", json=payload)
    assert response.status_code == 200
    assert API_KEY not in response.text

    stored = entorno["config_store"].get(created["id"])
    assert stored.name == "pfsense-renombrado"
    assert stored.api_key == API_KEY
    assert stored.api_secret == API_SECRET


def test_put_con_valor_nuevo_actualiza_secretos(entorno: dict) -> None:
    client = entorno["client"]
    created = _create_firewall(client)
    payload = dict(FIREWALL_PAYLOAD)
    payload["api_key"] = "clave-api-nueva-1111111111111"
    response = client.put(f"/api/firewalls/{created['id']}", json=payload)
    assert response.status_code == 200
    stored = entorno["config_store"].get(created["id"])
    assert stored.api_key == "clave-api-nueva-1111111111111"
    assert stored.api_secret == API_SECRET


def test_probar_firewall_resuelve_mascaras(entorno: dict) -> None:
    client = entorno["client"]
    _create_firewall(client)
    entry = client.get("/api/firewalls").json()[0]

    payload = dict(FIREWALL_PAYLOAD)
    payload["api_key"] = entry["api_key"]
    payload["api_secret"] = entry["api_secret"]
    response = client.post("/api/firewalls/test", json=payload)
    assert response.status_code == 200
    tested = entorno["statuses"][-1]
    assert tested.api_key == API_KEY
    assert tested.api_secret == API_SECRET


def test_plugins_enmascara_shared_secret(entorno: dict) -> None:
    client = entorno["client"]
    response = client.get("/api/plugins")
    assert response.status_code == 200
    assert NPM_SECRET not in response.text
    mimosanpm = next(p for p in response.json() if p["name"] == "mimosanpm")
    masked = mimosanpm["config"]["shared_secret"]
    assert masked and masked != NPM_SECRET


def test_put_mimosanpm_con_mascara_conserva_secreto(entorno: dict) -> None:
    client = entorno["client"]
    mimosanpm = next(
        p for p in client.get("/api/plugins").json() if p["name"] == "mimosanpm"
    )
    masked = mimosanpm["config"]["shared_secret"]
    response = client.put(
        "/api/plugins/mimosanpm",
        json={"enabled": True, "shared_secret": masked, "rotate_secret": False},
    )
    assert response.status_code == 200
    assert NPM_SECRET not in response.text

    stored = PluginConfigStore(db_path=entorno["db_path"]).get_mimosanpm()
    assert stored.shared_secret == NPM_SECRET


def test_rotar_secreto_mimosanpm_devuelve_el_nuevo(entorno: dict) -> None:
    client = entorno["client"]
    response = client.put(
        "/api/plugins/mimosanpm",
        json={"enabled": True, "rotate_secret": True},
    )
    assert response.status_code == 200
    nuevo = response.json()["shared_secret"]
    stored = PluginConfigStore(db_path=entorno["db_path"]).get_mimosanpm()
    # Tras rotar, la respuesta enseña el secreto nuevo (hay que poder copiarlo
    # al agente); en adelante los GET lo enmascaran.
    assert nuevo == stored.shared_secret
    assert nuevo != NPM_SECRET


def test_ingest_mimosanpm_valida_token(entorno: dict) -> None:
    client = entorno["client"]
    alerts = {"alerts": [{"source_ip": "203.0.113.7", "host": "example.invalid"}]}

    bad = client.post(
        "/api/plugins/mimosanpm/ingest",
        json=alerts,
        headers={"X-Mimosa-Token": "token-incorrecto"},
    )
    assert bad.status_code == 401

    # Con el token correcto pasa la autenticación (y falla después solo si
    # faltan alertas: 400, no 401).
    empty = client.post(
        "/api/plugins/mimosanpm/ingest",
        json={"alerts": []},
        headers={"X-Mimosa-Token": NPM_SECRET},
    )
    assert empty.status_code == 400
