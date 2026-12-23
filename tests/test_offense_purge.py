"""Purga automática de ofensas antiguas (tarea operacion#3).

Cubre: (1) tras la purga no quedan ofensas más antiguas que la retención
salvo las de atacantes habituales, (2) las ofensas recientes y las de IPs
habituales se conservan, (3) el borrado va por lotes, cada uno en su propia
transacción.
"""
from datetime import datetime, timedelta, timezone
from pathlib import Path

import conftest  # noqa: F401 - añade la raíz del repo al sys.path

from mimosa.core.offenses import OffenseStore


def _make_store(tmp_path: Path) -> OffenseStore:
    return OffenseStore(db_path=tmp_path / "mimosa.db")


def _record_offenses(store: OffenseStore, ip: str, *, age_days: int = 0, count: int = 1) -> None:
    """Registra ofensas y, si procede, las envejece a ``age_days`` días."""

    for _ in range(count):
        offense = store.record(source_ip=ip, description="test purge")
        if age_days:
            created = datetime.now(timezone.utc) - timedelta(days=age_days)
            with store._connection() as conn:
                conn.execute(
                    "UPDATE offenses SET created_at = ?, created_at_epoch = ? WHERE id = ?;",
                    (created.isoformat(), int(created.timestamp()), offense.id),
                )


def _set_blocks_count(store: OffenseStore, ip: str, blocks: int) -> None:
    with store._connection() as conn:
        conn.execute(
            "UPDATE ip_profiles SET blocks_count = ? WHERE ip = ?;",
            (blocks, ip),
        )


def _count_by_ip(store: OffenseStore, ip: str) -> int:
    return store.count_by_ip(ip)


def _count_ip_profiles(store: OffenseStore) -> int:
    with store._connection() as conn:
        row = conn.execute("SELECT COUNT(*) FROM ip_profiles;").fetchone()
    return int(row[0])


def test_purga_borra_antiguas_y_respeta_recientes_y_habituales(tmp_path: Path) -> None:
    store = _make_store(tmp_path)

    ip_normal = "203.0.113.1"  # 1 bloqueo: se purga lo antiguo
    ip_habitual = "203.0.113.2"  # 4 bloqueos (umbral): exenta
    ip_limite = "203.0.113.3"  # 3 bloqueos (bajo el umbral): se purga

    _record_offenses(store, ip_normal, age_days=100, count=3)
    _record_offenses(store, ip_normal, count=2)  # recientes
    _record_offenses(store, ip_habitual, age_days=100, count=2)
    _record_offenses(store, ip_limite, age_days=100, count=2)

    _set_blocks_count(store, ip_normal, 1)
    _set_blocks_count(store, ip_habitual, 4)
    _set_blocks_count(store, ip_limite, 3)

    profiles_before = _count_ip_profiles(store)

    deleted = store.purge_old_offenses(retention_days=90, exempt_min_blocks=4)

    assert deleted == 5  # 3 antiguas de ip_normal + 2 de ip_limite
    assert _count_by_ip(store, ip_normal) == 2  # solo las recientes
    assert _count_by_ip(store, ip_habitual) == 2  # exenta: conserva las antiguas
    assert _count_by_ip(store, ip_limite) == 0
    # No queda ninguna ofensa más antigua que la retención salvo las exentas.
    cutoff = datetime.now(timezone.utc) - timedelta(days=90)
    with store._connection() as conn:
        rows = conn.execute(
            "SELECT DISTINCT source_ip FROM offenses WHERE created_at < ?;",
            (cutoff.isoformat(),),
        ).fetchall()
    assert {row[0] for row in rows} == {ip_habitual}
    # ip_profiles no se purga.
    assert _count_ip_profiles(store) == profiles_before


def test_retencion_configurable_y_cero_desactiva(tmp_path: Path) -> None:
    store = _make_store(tmp_path)
    ip = "198.51.100.7"
    _record_offenses(store, ip, age_days=10, count=2)

    # Con retención mayor que la antigüedad no se borra nada.
    assert store.purge_old_offenses(retention_days=30, exempt_min_blocks=4) == 0
    assert _count_by_ip(store, ip) == 2

    # Retención 0 (o negativa) desactiva la purga.
    assert store.purge_old_offenses(retention_days=0, exempt_min_blocks=4) == 0
    assert _count_by_ip(store, ip) == 2

    # Con retención menor que la antigüedad se borran.
    assert store.purge_old_offenses(retention_days=7, exempt_min_blocks=4) == 2
    assert _count_by_ip(store, ip) == 0


def test_umbral_de_exencion_configurable(tmp_path: Path) -> None:
    store = _make_store(tmp_path)
    ip = "198.51.100.8"
    _record_offenses(store, ip, age_days=100, count=2)
    _set_blocks_count(store, ip, 2)

    # Con umbral 2 la IP cuenta como habitual y queda exenta.
    assert store.purge_old_offenses(retention_days=90, exempt_min_blocks=2) == 0
    assert _count_by_ip(store, ip) == 2

    # Umbral 0 desactiva la exención: se purga también a las habituales.
    assert store.purge_old_offenses(retention_days=90, exempt_min_blocks=0) == 2
    assert _count_by_ip(store, ip) == 0


def test_borrado_por_lotes_en_transacciones_separadas(tmp_path: Path) -> None:
    store = _make_store(tmp_path)
    ip_vieja = "192.0.2.10"
    ip_reciente = "192.0.2.20"
    _record_offenses(store, ip_vieja, age_days=100, count=25)
    _record_offenses(store, ip_reciente, count=2)

    # Cada lote abre su propia conexión/transacción: contamos las aperturas.
    connections = []
    original_connection = store._connection

    def counting_connection():
        conn = original_connection()
        connections.append(conn)
        return conn

    store._connection = counting_connection  # type: ignore[method-assign]
    try:
        deleted = store.purge_old_offenses(
            retention_days=90, exempt_min_blocks=4, batch_size=10
        )
    finally:
        store._connection = original_connection  # type: ignore[method-assign]

    assert deleted == 25
    # 10 + 10 + 5: tres transacciones, ninguna borra más que el lote.
    assert len(connections) == 3
    assert _count_by_ip(store, ip_vieja) == 0
    assert _count_by_ip(store, ip_reciente) == 2
