"""Tests de BlockRepository con base de datos temporal (sin levantar la web)."""
from datetime import datetime, timedelta, timezone
from pathlib import Path

from mimosa.core.repositories.block_repository import BlockRepository


def _make_repo(tmp_path: Path) -> BlockRepository:
    return BlockRepository(tmp_path / "mimosa.db")


def _insert(repo: BlockRepository, ip: str = "203.0.113.1", **overrides) -> int:
    now = overrides.pop("created_at", datetime.now(timezone.utc))
    params = {
        "ip": ip,
        "reason": "test",
        "source": "manual",
        "created_at": now,
        "expires_at": now + timedelta(minutes=30),
        "sync_with_firewall": True,
        "trigger_offense_id": None,
        "rule_id": None,
        "firewall_id": None,
        "reason_code": None,
        "expires_at_epoch": int((now + timedelta(minutes=30)).timestamp()),
    }
    params.update(overrides)
    return repo.insert_block(**params)


def test_insert_y_load_all_devuelven_entrada_completa(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    entry_id = _insert(
        repo,
        reason_code="rc-1",
        rule_id="regla-7",
        firewall_id="fw-1",
        trigger_offense_id=42,
    )

    entries = repo.load_all()
    assert len(entries) == 1
    entry = entries[0]
    assert entry.id == entry_id
    assert entry.ip == "203.0.113.1"
    assert entry.active is True
    assert entry.reason_code == "rc-1"
    assert entry.rule_id == "regla-7"
    assert entry.firewall_id == "fw-1"
    assert entry.trigger_offense_id == 42
    assert entry.created_at.tzinfo is not None
    assert entry.expires_at.tzinfo is not None


def test_insert_desactiva_bloqueo_activo_previo_de_la_misma_ip(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    first_id = _insert(repo)
    second_id = _insert(repo)

    by_id = {entry.id: entry for entry in repo.load_all()}
    assert by_id[first_id].active is False
    assert by_id[first_id].removed_at is not None
    assert by_id[second_id].active is True


def test_insert_actualiza_contadores_del_perfil(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    _insert(repo)
    _insert(repo)

    with repo._connection() as conn:
        row = conn.execute(
            "SELECT blocks_count, blocks_count_month FROM ip_profiles WHERE ip = ?;",
            ("203.0.113.1",),
        ).fetchone()
    assert row == (2, 2)

    repo.reset_monthly_blocks("203.0.113.1")
    with repo._connection() as conn:
        row = conn.execute(
            "SELECT blocks_count, blocks_count_month FROM ip_profiles WHERE ip = ?;",
            ("203.0.113.1",),
        ).fetchone()
    assert row == (2, 0)


def test_mark_removed_desactiva_por_ip(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    _insert(repo)
    repo.mark_removed("203.0.113.1", removed_at=datetime.now(timezone.utc))

    entry = repo.load_all()[0]
    assert entry.active is False
    assert entry.removed_at is not None


def test_latest_y_count_since_id(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    assert repo.latest() is None
    first_id = _insert(repo, ip="203.0.113.1")
    _insert(repo, ip="203.0.113.2")

    latest = repo.latest()
    assert latest is not None
    assert latest.ip == "203.0.113.2"
    assert repo.count_since_id(0) == 2
    assert repo.count_since_id(first_id) == 1


def test_deactivate_entries_por_id(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    first_id = _insert(repo, ip="203.0.113.1")
    second_id = _insert(repo, ip="203.0.113.2")
    now_iso = datetime.now(timezone.utc).isoformat()

    repo.deactivate_entries([(now_iso, first_id), (now_iso, second_id)])

    assert all(not entry.active for entry in repo.load_all())


def test_counts_by_ip_con_filtros(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    old = datetime.now(timezone.utc) - timedelta(days=10)
    _insert(repo, ip="203.0.113.1", created_at=old, expires_at=old + timedelta(minutes=5))
    _insert(repo, ip="203.0.113.1")
    _insert(repo, ip="203.0.113.2")

    assert repo.counts_by_ip() == {"203.0.113.1": 2, "203.0.113.2": 1}
    since = datetime.now(timezone.utc) - timedelta(days=1)
    assert repo.counts_by_ip(since=since) == {"203.0.113.1": 1, "203.0.113.2": 1}
    assert repo.counts_by_ip(active_only=True) == {"203.0.113.1": 1, "203.0.113.2": 1}


def test_forget_inactive_ips_borra_perfil_bloqueos_y_ofensas(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    _insert(repo, ip="203.0.113.1")
    # Sin last_offense_at, la IP cuenta como inactiva desde siempre.
    cutoff = datetime.now(timezone.utc) - timedelta(days=30)

    forgotten = repo.forget_inactive_ips(cutoff)

    assert forgotten == ["203.0.113.1"]
    assert repo.load_all() == []
    with repo._connection() as conn:
        assert conn.execute("SELECT COUNT(*) FROM ip_profiles;").fetchone()[0] == 0


def test_settings_persisten_y_se_recargan(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    assert repo.load_settings() == {}

    repo.save_settings(
        default_duration_minutes=45,
        sync_interval_seconds=120,
        ip_forget_days=90,
    )

    settings = repo.load_settings()
    assert settings["block_default_minutes"] == "45"
    assert settings["block_sync_interval_seconds"] == "120"
    assert settings["ip_forget_days"] == "90"


def test_delete_all_vacia_la_tabla(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    _insert(repo)
    repo.delete_all()
    assert repo.load_all() == []
