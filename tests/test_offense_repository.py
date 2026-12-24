"""Tests de OffenseRepository con base de datos temporal (sin levantar la web)."""
from datetime import datetime, timedelta, timezone
from pathlib import Path

from mimosa.core.repositories.offense_repository import (
    OffenseRepository,
    parse_iso_datetime,
)


def _make_repo(tmp_path: Path, **kwargs) -> OffenseRepository:
    return OffenseRepository(tmp_path / "mimosa.db", **kwargs)


def _insert(repo: OffenseRepository, ip: str = "203.0.113.1", **overrides) -> int:
    now = overrides.pop("created_at", datetime.now(timezone.utc))
    fields = {
        "plugin": "proxytrap",
        "event_id": "evt-1",
        "event_type": None,
        "method": None,
        "status_code": None,
        "protocol": None,
        "src_port": None,
        "dst_ip": None,
        "dst_port": None,
        "firewall_id": None,
        "rule_id": None,
        "tags": None,
    }
    fields.update(overrides.pop("fields", {}))
    params = {
        "source_ip": ip,
        "description": "test offense",
        "severity": "medio",
        "host": None,
        "path": None,
        "user_agent": None,
        "context_json": None,
        "fields": fields,
        "ingested_at": now,
        "created_at": now,
    }
    params.update(overrides)
    return repo.insert_offense(**params)


def test_parse_iso_datetime_tolera_z_y_valores_invalidos() -> None:
    parsed = parse_iso_datetime("2026-01-01T00:00:00Z")
    assert parsed is not None and parsed.tzinfo is not None
    assert parse_iso_datetime(None) is None
    assert parse_iso_datetime("no-es-fecha") is None


def test_insert_offense_crea_perfil_y_cuenta(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    offense_id = _insert(repo)
    _insert(repo)

    assert offense_id is not None
    assert repo.count_all() == 2
    assert repo.count_by_ip("203.0.113.1") == 2
    profile = repo.get_ip_profile("203.0.113.1")
    assert profile is not None
    assert profile.offenses == 2
    assert profile.last_offense_at is not None


def test_metadata_provider_se_invoca_solo_para_perfiles_nuevos(tmp_path: Path) -> None:
    calls: list[str] = []

    def provider(ip: str) -> dict:
        calls.append(ip)
        return {"reverse_dns": "example.test", "ip_type": "hosting"}

    repo = _make_repo(tmp_path, metadata_provider=provider)
    _insert(repo)
    _insert(repo)

    assert calls == ["203.0.113.1"]
    profile = repo.get_ip_profile("203.0.113.1")
    assert profile.reverse_dns == "example.test"
    assert profile.ip_type == "hosting"


def test_insert_many_toca_perfiles_y_persiste_filas(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    now = datetime.now(timezone.utc)
    row = (
        "203.0.113.9", "bulk", "medio", None, None, None, None,
        "portdetector", None, None, None, None, None,
        None, None, None, None, None, None,
        now.isoformat(), now.isoformat(), int(now.timestamp()),
    )
    repo.insert_many([(row, "203.0.113.9", now), (row, "203.0.113.9", now)])

    assert repo.count_by_ip("203.0.113.9") == 2
    profile = repo.get_ip_profile("203.0.113.9")
    assert profile.offenses == 2


def test_counts_by_plugin_since_id_incremental(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    _insert(repo, fields={"plugin": "proxytrap"})
    _insert(repo, fields={"plugin": "proxytrap"})
    _insert(repo, fields={"plugin": None})

    counts, max_id = repo.counts_by_plugin_since_id(0)
    assert counts == {"proxytrap": 2, "unknown": 1}
    assert max_id == 3

    # Sin filas nuevas, el incremento es vacío y el id máximo se conserva.
    counts, same_id = repo.counts_by_plugin_since_id(max_id)
    assert counts == {}
    assert same_id == max_id

    _insert(repo, fields={"plugin": "mimosanpm"})
    counts, new_max = repo.counts_by_plugin_since_id(max_id)
    assert counts == {"mimosanpm": 1}
    assert new_max == max_id + 1


def test_listados_y_filtros_basicos(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    old = datetime.now(timezone.utc) - timedelta(days=2)
    _insert(repo, ip="203.0.113.1", created_at=old, description="scan: puerto 22")
    _insert(repo, ip="203.0.113.2", description="scan: puerto 80")
    _insert(repo, ip="203.0.113.2", description="otra cosa")

    assert len(repo.list_recent(10)) == 3
    assert repo.latest().description == "otra cosa"
    assert len(repo.list_by_ip("203.0.113.2")) == 2
    assert len(repo.list_recent_by_description_prefix("scan:")) == 2
    since = datetime.now(timezone.utc) - timedelta(days=1)
    assert repo.count_by_description_prefix_since("scan:", since) == 1
    assert repo.last_seen_by_description_prefix("scan:") is not None
    assert repo.count_since(since) == 2
    assert repo.count_by_ip_since("203.0.113.2", since) == 2
    assert repo.count_since_id(1) == 2
    assert repo.offense_counts_by_ip() == {"203.0.113.1": 1, "203.0.113.2": 2}
    window = repo.offense_window_by_ip("203.0.113.2")
    assert window[0] is not None and window[1] is not None


def test_insert_offense_con_descripcion_y_fila_creada(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    now = datetime.now(timezone.utc)
    _insert(
        repo,
        context_json='{"port": 22}',
        fields={"tags": '["ssh"]', "dst_port": 22},
        created_at=now,
    )

    offense = repo.latest()
    assert offense.context == {"port": 22}
    assert offense.tags == '["ssh"]'
    assert offense.dst_port == 22
    assert offense.created_at_epoch == int(now.timestamp())


def test_whitelist_crud(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    created_at = datetime.now(timezone.utc)
    entry_id = repo.add_whitelist("192.0.2.0/24", "lab", created_at=created_at)

    entries = repo.list_whitelist()
    assert len(entries) == 1
    assert entries[0].id == entry_id
    assert entries[0].cidr == "192.0.2.0/24"

    repo.delete_whitelist(entry_id)
    assert repo.list_whitelist() == []


def test_upsert_y_touch_ip_profile(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    now = datetime.now(timezone.utc)
    repo.upsert_ip_profile("203.0.113.5", {"reverse_dns": "a.test"}, now=now)
    repo.upsert_ip_profile("203.0.113.5", {"reverse_dns": "b.test"}, now=now)

    profile = repo.get_ip_profile("203.0.113.5")
    assert profile.reverse_dns == "b.test"
    assert repo.count_ip_profiles() == 1

    later = now + timedelta(minutes=5)
    repo.touch_ip_profile("203.0.113.5", seen_at=later)
    profile = repo.get_ip_profile("203.0.113.5")
    assert profile.last_seen.isoformat() == later.isoformat()
    # El toque sin ofensas no incrementa el contador.
    assert profile.offenses == 0


def test_purge_old_offenses_respeta_exenciones(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    old = datetime.now(timezone.utc) - timedelta(days=100)
    _insert(repo, ip="203.0.113.1", created_at=old)
    _insert(repo, ip="203.0.113.2", created_at=old)
    # Marcar la primera IP como atacante habitual.
    with repo._connection() as conn:
        conn.execute(
            "UPDATE ip_profiles SET blocks_count = 5 WHERE ip = ?;",
            ("203.0.113.1",),
        )

    deleted = repo.purge_old_offenses(retention_days=90, exempt_min_blocks=4)
    assert deleted == 1
    assert repo.count_by_ip("203.0.113.1") == 1
    assert repo.count_by_ip("203.0.113.2") == 0


def test_delete_offenses_and_profiles(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    _insert(repo)
    repo.delete_offenses_and_profiles()
    assert repo.count_all() == 0
    assert repo.count_ip_profiles() == 0
