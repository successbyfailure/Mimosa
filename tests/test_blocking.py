from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3

from mimosa.core.blocking import BlockManager
from mimosa.core.offenses import OffenseStore


def _active_count(db_path: Path, ip: str) -> int:
    with sqlite3.connect(db_path) as conn:
        row = conn.execute(
            "SELECT COUNT(*) FROM blocks WHERE ip = ? AND active = 1;",
            (ip,),
        ).fetchone()
    return int(row[0] if row else 0)


def test_add_replaces_previous_active_block_for_same_ip(tmp_path: Path) -> None:
    db_path = tmp_path / "blocking.db"
    OffenseStore(db_path=db_path)
    manager = BlockManager(db_path=db_path)

    first = manager.add("203.0.113.10", "first block", duration_minutes=60)
    second = manager.add("203.0.113.10", "second block", duration_minutes=120)

    active = manager.get_active_block("203.0.113.10")
    assert active is not None
    assert active.id == second.id
    assert _active_count(db_path, "203.0.113.10") == 1

    history = sorted(manager.history_for_ip("203.0.113.10"), key=lambda entry: entry.id or 0)
    assert len(history) == 2
    assert history[0].id == first.id
    assert history[0].active is False
    assert history[0].removed_at is not None
    assert history[1].id == second.id
    assert history[1].active is True


def test_load_state_deactivates_expired_active_rows(tmp_path: Path) -> None:
    db_path = tmp_path / "blocking.db"
    OffenseStore(db_path=db_path)
    manager = BlockManager(db_path=db_path)
    entry = manager.add("198.51.100.20", "expired block", duration_minutes=60)

    expired_at = datetime.now(timezone.utc) - timedelta(days=1)
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            UPDATE blocks
            SET expires_at = ?, expires_at_epoch = ?, active = 1, removed_at = NULL
            WHERE id = ?;
            """,
            (expired_at.isoformat(), int(expired_at.timestamp()), entry.id),
        )

    reloaded = BlockManager(db_path=db_path)

    assert reloaded.get_active_block("198.51.100.20") is None
    assert _active_count(db_path, "198.51.100.20") == 0

    history = reloaded.history_for_ip("198.51.100.20")
    assert len(history) == 1
    assert history[0].active is False
    assert history[0].removed_at is not None


def test_remove_after_restart_stamps_active_entry_not_legacy(tmp_path: Path) -> None:
    """Tras un reinicio _history se carga DESC; remove() debe estampar la
    entrada activa real, no la fila legacy más vieja con removed_at NULL."""
    db_path = tmp_path / "blocking.db"
    OffenseStore(db_path=db_path)
    manager = BlockManager(db_path=db_path)
    entry = manager.add("203.0.113.77", "active block", duration_minutes=60)

    # Fila legacy: inactiva pero con removed_at NULL y más antigua
    # (la BD de producción tiene filas así).
    old_created = datetime.now(timezone.utc) - timedelta(days=3)
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO blocks (ip, reason, source, created_at, expires_at, active, removed_at, sync_with_firewall)
            VALUES (?, 'legacy', 'manual', ?, NULL, 0, NULL, 1);
            """,
            ("203.0.113.77", old_created.isoformat()),
        )

    reloaded = BlockManager(db_path=db_path)
    reloaded.remove("203.0.113.77")

    assert reloaded.get_active_block("203.0.113.77") is None
    history = {e.id: e for e in reloaded.history_for_ip("203.0.113.77")}
    assert history[entry.id].active is False
    assert history[entry.id].removed_at is not None


def test_load_state_duplicate_active_rows_persist_removed_at_now(tmp_path: Path) -> None:
    """Un duplicado activo NO caducado debe persistir removed_at ~ahora,
    no su expires_at futuro."""
    db_path = tmp_path / "blocking.db"
    OffenseStore(db_path=db_path)
    manager = BlockManager(db_path=db_path)
    first = manager.add("192.0.2.50", "older block", duration_minutes=120)
    manager.add("192.0.2.50", "newer block", duration_minutes=120)

    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "UPDATE blocks SET active = 1, removed_at = NULL WHERE id = ?;",
            (first.id,),
        )

    before = datetime.now(timezone.utc)
    reloaded = BlockManager(db_path=db_path)
    after = datetime.now(timezone.utc)

    with sqlite3.connect(db_path) as conn:
        row = conn.execute(
            "SELECT removed_at FROM blocks WHERE id = ?;", (first.id,)
        ).fetchone()
    assert row is not None and row[0] is not None
    removed_at = datetime.fromisoformat(row[0])
    if removed_at.tzinfo is None:
        removed_at = removed_at.replace(tzinfo=timezone.utc)
    assert before <= removed_at <= after

    history = {e.id: e for e in reloaded.history_for_ip("192.0.2.50")}
    assert history[first.id].removed_at == removed_at


def test_load_state_survives_locked_database_on_cleanup(
    tmp_path: Path, monkeypatch
) -> None:
    """Si la limpieza de filas obsoletas falla (database is locked), el
    arranque no debe abortar: el estado en memoria ya queda correcto."""
    db_path = tmp_path / "blocking.db"
    OffenseStore(db_path=db_path)
    manager = BlockManager(db_path=db_path)
    entry = manager.add("198.51.100.99", "expired block", duration_minutes=60)

    expired_at = datetime.now(timezone.utc) - timedelta(days=1)
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            UPDATE blocks
            SET expires_at = ?, expires_at_epoch = ?, active = 1, removed_at = NULL
            WHERE id = ?;
            """,
            (expired_at.isoformat(), int(expired_at.timestamp()), entry.id),
        )

    real_connection = BlockManager._connection

    class _LockedConnection:
        def __init__(self, inner) -> None:
            self._inner = inner

        def _check(self, sql: str) -> None:
            if sql.strip().upper().startswith("UPDATE BLOCKS"):
                raise sqlite3.OperationalError("database is locked")

        def execute(self, sql, params=None):
            self._check(sql)
            return self._inner.execute(sql, params)

        def executemany(self, sql, seq):
            self._check(sql)
            return self._inner.executemany(sql, seq)

        def __enter__(self):
            self._inner.__enter__()
            return self

        def __exit__(self, exc_type, exc, tb):
            return self._inner.__exit__(exc_type, exc, tb)

    monkeypatch.setattr(
        BlockManager, "_connection", lambda self: _LockedConnection(real_connection(self))
    )

    reloaded = BlockManager(db_path=db_path)  # no debe lanzar

    assert reloaded.get_active_block("198.51.100.99") is None
    history = {e.id: e for e in reloaded.history_for_ip("198.51.100.99")}
    assert history[entry.id].active is False
    assert history[entry.id].removed_at is not None


def test_load_state_deactivates_duplicate_active_rows(tmp_path: Path) -> None:
    db_path = tmp_path / "blocking.db"
    OffenseStore(db_path=db_path)
    manager = BlockManager(db_path=db_path)
    first = manager.add("192.0.2.40", "older block", duration_minutes=60)
    second = manager.add("192.0.2.40", "newer block", duration_minutes=120)

    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "UPDATE blocks SET active = 1, removed_at = NULL WHERE id = ?;",
            (first.id,),
        )

    reloaded = BlockManager(db_path=db_path)

    active = reloaded.get_active_block("192.0.2.40")
    assert active is not None
    assert active.id == second.id
    assert _active_count(db_path, "192.0.2.40") == 1

    history = {entry.id: entry for entry in reloaded.history_for_ip("192.0.2.40")}
    assert history[first.id].active is False
    assert history[first.id].removed_at is not None
    assert history[second.id].active is True
