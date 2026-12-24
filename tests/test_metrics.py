"""Tarea observabilidad#2: métricas Prometheus públicas en ``GET /metrics``.

Responde sin sesión en formato Prometheus con agregados calculados al
scrape: ofensas por plugin (contador incremental, sin recorrer la tabla),
bloqueos activos, estado/edad/latencia del último sync con el firewall y
tamaño del fichero de la BD. Nunca IPs, nombres ni configuración.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, Iterator
from unittest.mock import patch

import pytest
from prometheus_client.parser import text_string_to_metric_families
from starlette.testclient import TestClient

import conftest  # noqa: F401 - añade la raíz del repo al sys.path

from mimosa.core.blocking import BlockManager
from mimosa.core.offenses import OffenseStore
from mimosa.web.app import create_app
from mimosa.web.auth import UserStore


@pytest.fixture()
def offense_store(tmp_path: Path) -> OffenseStore:
    return OffenseStore(db_path=tmp_path / "mimosa.db")


@pytest.fixture()
def block_manager(tmp_path: Path) -> BlockManager:
    manager = BlockManager(db_path=tmp_path / "mimosa.db")
    # El mantenimiento del arranque ejecuta forget_inactive_ips, que borra
    # bloqueos de IPs cuyo perfil no tiene last_offense_at (como las que
    # bloquean estos tests sin registrar ofensa) y hace flaky el recuento.
    manager.ip_forget_days = 0
    return manager


@pytest.fixture()
def app(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    offense_store: OffenseStore,
    block_manager: BlockManager,
):
    monkeypatch.setenv("MIMOSA_DISABLE_PLUGINS", "true")
    monkeypatch.delenv("MIMOSA_UNBLOCK_PORT", raising=False)
    user_store = UserStore(path=tmp_path / "users.json")

    with patch("mimosa.web.app.UserStore", lambda: user_store):
        return create_app(
            offense_store=offense_store,
            block_manager=block_manager,
            proxytrap_stats_path=tmp_path / "proxytrap.json",
            portdetector_stats_path=tmp_path / "portdetector.json",
        )


@pytest.fixture()
def client(app) -> Iterator[TestClient]:
    with TestClient(app) as client:
        yield client


def _scrape(client: TestClient) -> Dict[str, Dict[tuple, float]]:
    """Devuelve {nombre_metrica: {labels_ordenadas: valor}} del scrape."""

    response = client.get("/metrics")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")

    metrics: Dict[str, Dict[tuple, float]] = {}
    for family in text_string_to_metric_families(response.text):
        for sample in family.samples:
            metrics.setdefault(sample.name, {})[
                tuple(sorted(sample.labels.items()))
            ] = sample.value
    return metrics


def test_metrics_responde_sin_sesion_en_formato_prometheus(client: TestClient) -> None:
    metrics = _scrape(client)

    # Las familias existen aunque aún no haya datos ni sync.
    assert "mimosa_active_blocks" in metrics
    assert metrics["mimosa_active_blocks"][()] == 0
    assert "mimosa_database_size_bytes" in metrics
    assert metrics["mimosa_database_size_bytes"][()] > 0
    # Sin firewall configurado no hay muestras de sync, pero el scrape es válido.
    assert metrics.get("mimosa_firewall_sync_age_seconds", {}) == {}
    assert metrics.get("mimosa_firewall_sync_success", {}) == {}
    assert metrics.get("mimosa_firewall_check_latency_seconds", {}) == {}


def test_metrics_cuenta_ofensas_por_plugin_incrementalmente(
    client: TestClient, offense_store: OffenseStore
) -> None:
    offense_store.record(source_ip="203.0.113.7", description="x", plugin="proxytrap")
    offense_store.record(source_ip="203.0.113.7", description="x", plugin="proxytrap")
    offense_store.record(source_ip="203.0.113.8", description="x", plugin="portdetector")
    offense_store.record(source_ip="203.0.113.9", description="x")  # sin plugin

    counts = _scrape(client)["mimosa_offenses_total"]
    assert counts[(("plugin", "proxytrap"),)] == 2
    assert counts[(("plugin", "portdetector"),)] == 1
    assert counts[(("plugin", "unknown"),)] == 1

    # Segundo scrape: solo cuenta las filas nuevas y acumula sobre lo anterior.
    offense_store.record(source_ip="203.0.113.7", description="x", plugin="proxytrap")
    counts = _scrape(client)["mimosa_offenses_total"]
    assert counts[(("plugin", "proxytrap"),)] == 3
    assert counts[(("plugin", "portdetector"),)] == 1


def test_metrics_expone_bloqueos_activos_y_sync(
    client: TestClient, block_manager: BlockManager, app
) -> None:
    block_manager.add("203.0.113.50", "test", duration_minutes=60)
    block_manager.add("203.0.113.51", "test", duration_minutes=60)
    # Estado que dejarían el gestor y el bucle de mantenimiento tras un sync.
    block_manager._last_sync = datetime.now(timezone.utc) - timedelta(seconds=30)
    app.state.firewall_sync_last_status = "ok"
    app.state.firewall_sync_last_latency_seconds = 0.25

    metrics = _scrape(client)
    assert metrics["mimosa_active_blocks"][()] == 2
    assert 25 <= metrics["mimosa_firewall_sync_age_seconds"][()] <= 120
    assert metrics["mimosa_firewall_sync_success"][()] == 1
    assert metrics["mimosa_firewall_check_latency_seconds"][()] == 0.25

    app.state.firewall_sync_last_status = "error"
    assert _scrape(client)["mimosa_firewall_sync_success"][()] == 0


def test_metrics_no_expone_datos_sensibles(
    client: TestClient, offense_store: OffenseStore, block_manager: BlockManager
) -> None:
    offense_store.record(
        source_ip="198.51.100.23",
        description="GET /wp-admin",
        plugin="proxytrap",
        host="victima.example.org",
        user_agent="EvilBot/1.0",
    )
    block_manager.add("198.51.100.23", "ofensa proxytrap", duration_minutes=60)

    body = client.get("/metrics").text
    assert "198.51.100.23" not in body
    assert "victima.example.org" not in body
    assert "EvilBot" not in body
    assert "wp-admin" not in body


def test_counts_by_plugin_since_id_devuelve_delta_y_max_id(tmp_path: Path) -> None:
    store = OffenseStore(db_path=tmp_path / "ofensas.db")
    store.record(source_ip="203.0.113.1", description="x", plugin="proxytrap")
    second = store.record(source_ip="203.0.113.2", description="x", plugin="portdetector")

    counts, max_id = store.counts_by_plugin_since_id(0)
    assert counts == {"proxytrap": 1, "portdetector": 1}
    assert max_id == second.id

    third = store.record(source_ip="203.0.113.3", description="x", plugin="proxytrap")
    counts, max_id = store.counts_by_plugin_since_id(second.id)
    assert counts == {"proxytrap": 1}
    assert max_id == third.id

    # Sin filas nuevas: delta vacío y el id no retrocede.
    counts, max_id = store.counts_by_plugin_since_id(third.id)
    assert counts == {}
    assert max_id == third.id
