"""Métricas Prometheus calculadas al scrape (tarea observabilidad#2).

Sin instrumentar el código por dentro: igual que ``/healthz``, el colector
lee al vuelo los stores y el estado del gestor de bloqueos. Solo expone
agregados (recuentos, edades, latencias): nunca IPs, nombres ni
configuración.

El contador de ofensas por plugin no puede recorrer la tabla en cada
scrape (en producción hay millones de filas): la primera pasada hace una
única query agregada por índice y las siguientes solo cuentan las filas
nuevas (``id`` mayor que el último visto), acumulando en memoria. El
contador se reinicia al reiniciar el proceso; Prometheus trata ese reset
como cualquier reinicio de contador.
"""
from __future__ import annotations

import threading
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Dict, Iterable, Optional

from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily
from prometheus_client.registry import Collector

if TYPE_CHECKING:  # solo para anotaciones; evita ciclos de import
    from fastapi import FastAPI

    from mimosa.core.blocking import BlockManager
    from mimosa.core.offenses import OffenseStore


class MimosaCollector(Collector):
    """Colector que construye las métricas en el momento del scrape."""

    def __init__(
        self,
        *,
        offense_store: "OffenseStore",
        block_manager: "BlockManager",
        app: "FastAPI",
    ) -> None:
        self._offense_store = offense_store
        self._block_manager = block_manager
        self._app = app
        self._plugin_counts: Dict[str, int] = {}
        self._last_offense_id = 0
        self._lock = threading.Lock()

    def _offenses_by_plugin(self) -> Dict[str, int]:
        """Acumulado por plugin, actualizado solo con las filas nuevas."""

        with self._lock:
            new_counts, max_id = self._offense_store.counts_by_plugin_since_id(
                self._last_offense_id
            )
            for plugin, count in new_counts.items():
                self._plugin_counts[plugin] = self._plugin_counts.get(plugin, 0) + count
            if max_id > self._last_offense_id:
                self._last_offense_id = max_id
            return dict(self._plugin_counts)

    def collect(self) -> Iterable[CounterMetricFamily | GaugeMetricFamily]:
        now = datetime.now(timezone.utc)

        offenses = CounterMetricFamily(
            "mimosa_offenses",
            "Ofensas registradas por plugin (acumulado desde el arranque de la BD; "
            "se reinicia con el proceso)",
            labels=["plugin"],
        )
        for plugin, count in sorted(self._offenses_by_plugin().items()):
            offenses.add_metric([plugin], count)
        yield offenses

        yield GaugeMetricFamily(
            "mimosa_active_blocks",
            "Bloqueos activos ahora mismo (IPs en el alias del firewall)",
            value=len(self._block_manager.list()),
        )

        last_sync = self._block_manager.last_sync_at
        sync_age = GaugeMetricFamily(
            "mimosa_firewall_sync_age_seconds",
            "Segundos desde el último sync completado con el firewall "
            "(ausente si nunca ha habido sync)",
        )
        if last_sync is not None:
            sync_age.add_metric([], max((now - last_sync).total_seconds(), 0.0))
        yield sync_age

        # Estado y latencia los apunta el bucle de mantenimiento en app.state.
        status: Optional[str] = getattr(
            self._app.state, "firewall_sync_last_status", None
        )
        sync_success = GaugeMetricFamily(
            "mimosa_firewall_sync_success",
            "1 si el último sync con el firewall terminó bien, 0 si falló "
            "(ausente si aún no se ha intentado)",
        )
        if status is not None:
            sync_success.add_metric([], 1.0 if status == "ok" else 0.0)
        yield sync_success

        latency: Optional[float] = getattr(
            self._app.state, "firewall_sync_last_latency_seconds", None
        )
        check_latency = GaugeMetricFamily(
            "mimosa_firewall_check_latency_seconds",
            "Duración del último sync completado con el firewall, en segundos "
            "(ausente hasta el primer sync real)",
        )
        if latency is not None:
            check_latency.add_metric([], float(latency))
        yield check_latency

        db_size = self._offense_store.database_size_bytes()
        db_size_metric = GaugeMetricFamily(
            "mimosa_database_size_bytes",
            "Tamaño del fichero SQLite en bytes (ausente con Postgres)",
        )
        if db_size is not None:
            db_size_metric.add_metric([], float(db_size))
        yield db_size_metric


__all__ = ["MimosaCollector"]
