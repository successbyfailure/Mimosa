"""Tests de concurrencia para BlockManager (tarea operacion#5).

Reproducen el «RuntimeError: dictionary changed size during iteration» visto
en producción el 23-12-2026: el bucle de mantenimiento ejecuta
``sync_with_firewall`` mientras las peticiones web añaden/quitan bloqueos.
"""
from __future__ import annotations

import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Optional

import pytest

from mimosa.core.blocking import BlockManager
from mimosa.core.offenses import OffenseStore


class FakeGateway:
    """Gateway de firewall en memoria, sin red."""

    def __init__(self) -> None:
        self.blocked: set[str] = set()

    def list_blocks(self) -> List[str]:
        return list(self.blocked)

    def block_ip(self, ip: str, reason: str, duration_minutes: Optional[int] = None) -> None:
        self.blocked.add(ip)

    def unblock_ip(self, ip: str) -> None:
        self.blocked.discard(ip)


@pytest.fixture()
def manager(tmp_path: Path) -> BlockManager:
    db_path = tmp_path / "blocking.db"
    OffenseStore(db_path=db_path)
    return BlockManager(db_path=db_path)


def test_sync_survives_block_removed_mid_iteration(manager: BlockManager) -> None:
    """Un remove() concurrente en plena iteración del sync no debe abortarlo.

    Reproducción determinista: el checker de whitelist se evalúa para cada IP
    mientras ``sync_with_firewall`` itera los bloqueos activos, así que mutar
    los bloqueos desde él equivale a que otro hilo gane el GIL a mitad de la
    iteración (lo que pasa en producción con las peticiones web).
    """
    for i in range(20):
        manager.add(f"10.2.0.{i}", "seed", duration_minutes=60)
    victim = "10.3.0.1"
    manager.add(victim, "se eliminará durante el sync", duration_minutes=60)

    state = {"removed": False}

    def checker(ip: str) -> bool:
        if not state["removed"]:
            state["removed"] = True
            manager.remove(victim)
        return False  # nada está en whitelist

    manager.set_whitelist_checker(checker)

    result = manager.sync_with_firewall(FakeGateway(), force=True)

    assert state["removed"] is True
    assert isinstance(result, dict)
    assert manager.get_active_block(victim) is None


def test_sync_with_firewall_survives_concurrent_adds(manager: BlockManager) -> None:
    """sync_with_firewall no debe abortar mientras otro hilo añade bloqueos.

    Antes del arreglo, la iteración de ``self._blocks`` sin lock lanza
    «RuntimeError: dictionary changed size during iteration» y el sync aborta
    a mitad (causa probable de la deriva BD↔alias).
    """
    for i in range(1000):
        manager.add(f"10.0.{i // 256}.{i % 256}", "seed", duration_minutes=60)

    gateway = FakeGateway()
    errors: List[BaseException] = []
    stop = threading.Event()

    def mutator() -> None:
        # Solo altas de IPs nuevas: cada una cambia el tamaño del dict.
        i = 0
        while not stop.is_set():
            ip = f"10.9.{(i // 256) % 256}.{i % 256}"
            try:
                manager.add(ip, "churn", duration_minutes=60)
            except BaseException as exc:  # noqa: BLE001 - queremos verlo todo
                errors.append(exc)
                return
            i += 1

    old_interval = sys.getswitchinterval()
    sys.setswitchinterval(1e-5)  # fuerza intercalado fino entre hilos
    thread = threading.Thread(target=mutator, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 15
        for _ in range(200):
            if time.monotonic() > deadline:
                break
            manager.sync_with_firewall(gateway, force=True)
    except BaseException as exc:  # noqa: BLE001
        errors.append(exc)
    finally:
        stop.set()
        thread.join(timeout=10)
        sys.setswitchinterval(old_interval)

    assert not errors, f"El sync o el mutador abortaron: {errors!r}"


def test_history_readers_survive_concurrent_mutation(manager: BlockManager) -> None:
    """history() y los agregados sobre _history no deben romper con mutación concurrente."""
    for i in range(100):
        manager.add(f"10.1.0.{i % 256}", "seed", duration_minutes=60)

    errors: List[BaseException] = []
    stop = threading.Event()

    def mutator() -> None:
        i = 0
        while not stop.is_set():
            ip = f"10.8.0.{i % 256}"
            try:
                manager.add(ip, "churn", duration_minutes=60)
                manager.remove(ip)
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)
                return
            i += 1

    old_interval = sys.getswitchinterval()
    sys.setswitchinterval(1e-5)
    thread = threading.Thread(target=mutator, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10
        for _ in range(50):
            if time.monotonic() > deadline:
                break
            manager.history()
            manager.history_for_ip("10.1.0.1")
            manager.count_for_ip_month("10.1.0.1")
            manager.count_all()
            manager.count_since(datetime.now(timezone.utc) - timedelta(minutes=5))
            manager.recent_activity(limit=10)
            manager.timeline(window=timedelta(hours=1), bucket="minute")
    except BaseException as exc:  # noqa: BLE001
        errors.append(exc)
    finally:
        stop.set()
        thread.join(timeout=10)
        sys.setswitchinterval(old_interval)

    assert not errors, f"Un lector o el mutador abortaron: {errors!r}"
