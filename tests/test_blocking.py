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
