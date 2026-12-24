"""Tarea observabilidad#1: punto de salud público para monitores externos.

``GET /healthz`` responde sin sesión con el estado por componente (BD,
mantenimiento, edad del último sync con el firewall y plugins) y devuelve 503
si la BD falla o si el mantenimiento lleva demasiado sin correr. No consulta
el firewall en caliente ni expone IPs, nombres o configuración.
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone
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


@pytest.fixture()
def app(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("MIMOSA_DISABLE_PLUGINS", "true")
    monkeypatch.delenv("MIMOSA_UNBLOCK_PORT", raising=False)
    db_path = tmp_path / "mimosa.db"
    offense_store = OffenseStore(db_path=db_path)
    user_store = UserStore(path=tmp_path / "users.json")

    with patch("mimosa.web.app.UserStore", lambda: user_store):
        return create_app(
            offense_store=offense_store,
            block_manager=BlockManager(db_path=db_path),
            proxytrap_stats_path=tmp_path / "proxytrap.json",
            portdetector_stats_path=tmp_path / "portdetector.json",
        )


@pytest.fixture()
def client(app) -> Iterator[TestClient]:
    # Context manager para que corran los eventos de startup (el bucle de
    # mantenimiento), igual que en el despliegue real.
    with TestClient(app) as client:
        yield client


class BaseDatosRota:
    """Sustituto de la BD cuyo connect() siempre falla."""

    def connect(self):
        raise RuntimeError("base de datos caída")


def test_healthz_devuelve_200_sin_sesion_con_estado_por_componente(client: TestClient) -> None:
    response = client.get("/healthz")

    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    components = data["components"]
    assert components["database"]["status"] == "ok"
    assert components["maintenance"]["status"] == "ok"
    assert components["maintenance"]["task_alive"] is True
    # Sin firewall configurado nunca ha habido sync: se informa, no castiga.
    assert components["firewall_sync"]["status"] == "never"
    assert components["firewall_sync"]["last_sync_age_seconds"] is None
    assert set(components["plugins"]) == {"proxytrap", "portdetector", "mimosanpm"}
    assert all(isinstance(flag, bool) for flag in components["plugins"].values())


def test_healthz_no_expone_datos_sensibles(client: TestClient) -> None:
    payload = json.dumps(client.get("/healthz").json())

    # Solo estados, edades y flags: nada con pinta de IP, URL o credencial.
    assert not any(
        palabra in payload
        for palabra in ("http", "secret", "token", "password", "10.0.0", "192.168")
    )


def test_healthz_devuelve_503_si_la_bd_falla(client: TestClient, app) -> None:
    app.state.database = BaseDatosRota()

    response = client.get("/healthz")

    assert response.status_code == 503
    data = response.json()
    assert data["status"] == "degraded"
    assert data["components"]["database"]["status"] == "error"


def test_healthz_devuelve_503_si_el_mantenimiento_no_corre(client: TestClient, app) -> None:
    # Espera a que acabe la primera pasada del bucle: si no, puede pisar el
    # timestamp envejecido que fija el test.
    deadline = time.monotonic() + 5
    while (
        getattr(app.state, "block_maintenance_last_run", None) is None
        and time.monotonic() < deadline
    ):
        time.sleep(0.05)
    assert getattr(app.state, "block_maintenance_last_run", None) is not None

    app.state.block_maintenance_last_run = datetime.now(timezone.utc) - timedelta(hours=1)

    response = client.get("/healthz")

    assert response.status_code == 503
    data = response.json()
    assert data["status"] == "degraded"
    assert data["components"]["maintenance"]["status"] == "stale"
    assert data["components"]["maintenance"]["last_run_age_seconds"] >= 3600
