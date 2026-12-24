"""Repository de persistencia de bloqueos (tabla ``blocks``).

Encapsula todo el SQL que antes vivía en ``BlockManager``. No conoce la
web ni los gateways de firewall: recibe la ruta de la base de datos (o
una factoría de conexiones) y trabaja solo con modelos de dominio.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from mimosa.core.database import (
    DEFAULT_DB_PATH,
    DatabaseError,
    get_database,
    insert_returning_id,
)
from mimosa.core.domain.block import BlockEntry
from mimosa.core.storage import ensure_database

_BLOCK_FIELDS = (
    "id, ip, reason, source, created_at, expires_at, active, synced_at, removed_at, "
    "sync_with_firewall, trigger_offense_id, rule_id, firewall_id, acknowledged_by, "
    "acknowledged_at, reason_code, expires_at_epoch"
)


def _parse_dt(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


class BlockRepository:
    """Operaciones de persistencia para bloqueos de IPs.

    ``connection_factory`` permite compartir el punto único de conexión
    del llamador (p. ej. ``BlockManager._connection``), de modo que la
    transaccionalidad y los parches de tests sigan aplicando.
    """

    def __init__(
        self,
        db_path: Path | str = DEFAULT_DB_PATH,
        *,
        connection_factory: Optional[Callable[[], object]] = None,
    ) -> None:
        self.db_path = ensure_database(db_path)
        self._db = get_database(db_path=self.db_path)
        self._connect = connection_factory or self._db.connect

    @property
    def backend(self) -> str:
        return self._db.backend

    def _connection(self):
        return self._connect()

    # Conversión filas <-> dominio -------------------------------------------------
    def _row_to_entry(self, row: tuple) -> BlockEntry:
        return BlockEntry(
            id=row[0],
            ip=row[1],
            reason=row[2],
            source=row[3],
            created_at=_parse_dt(row[4]),
            expires_at=_parse_dt(row[5]),
            active=bool(row[6]),
            synced_at=_parse_dt(row[7]),
            removed_at=_parse_dt(row[8]),
            sync_with_firewall=bool(row[9]) if len(row) > 9 else True,
            trigger_offense_id=row[10] if len(row) > 10 else None,
            rule_id=row[11] if len(row) > 11 else None,
            firewall_id=row[12] if len(row) > 12 else None,
            acknowledged_by=row[13] if len(row) > 13 else None,
            acknowledged_at=_parse_dt(row[14]) if len(row) > 14 else None,
            reason_code=row[15] if len(row) > 15 else None,
            expires_at_epoch=row[16] if len(row) > 16 else None,
        )

    # Perfil de IP (contadores de bloqueo) -----------------------------------------
    def _touch_ip_profile(self, conn, ip: str, *, seen_at: datetime) -> None:
        seen_at_iso = seen_at.isoformat()
        updated = conn.execute(
            """
            UPDATE ip_profiles
            SET last_seen = ?,
                last_block_at = CASE
                    WHEN last_block_at IS NULL OR last_block_at < ? THEN ?
                    ELSE last_block_at
                END,
                blocks_count = COALESCE(blocks_count, 0) + 1,
                blocks_count_month = COALESCE(blocks_count_month, 0) + 1
            WHERE ip = ?;
            """,
            (
                seen_at_iso,
                seen_at_iso,
                seen_at_iso,
                ip,
            ),
        ).rowcount
        if updated:
            return
        try:
            conn.execute(
                """
                INSERT INTO ip_profiles (
                    ip, geo, whois, reverse_dns, first_seen, last_seen, enriched_at,
                    ip_type, ip_type_confidence, ip_type_source, ip_type_provider,
                    isp, org, asn, is_proxy, is_mobile, is_hosting, offenses_count,
                    blocks_count, blocks_count_month, last_offense_at, last_block_at, country_code,
                    risk_score, labels, enriched_source
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    ip,
                    None,
                    None,
                    None,
                    seen_at_iso,
                    seen_at_iso,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    0,
                    0,
                    0,
                    0,
                    1,
                    1,
                    None,
                    seen_at_iso,
                    None,
                    None,
                    None,
                    None,
                ),
            )
        except DatabaseError as exc:
            # Carrera esperable bajo alta concurrencia: otro hilo insertó antes.
            error_text = str(exc).lower()
            if "unique" not in error_text and "duplicate key" not in error_text:
                raise
            conn.execute(
                """
                UPDATE ip_profiles
                SET last_seen = ?,
                    last_block_at = CASE
                        WHEN last_block_at IS NULL OR last_block_at < ? THEN ?
                        ELSE last_block_at
                    END,
                    blocks_count = COALESCE(blocks_count, 0) + 1,
                    blocks_count_month = COALESCE(blocks_count_month, 0) + 1
                WHERE ip = ?;
                """,
                (
                    seen_at_iso,
                    seen_at_iso,
                    seen_at_iso,
                    ip,
                ),
            )

    # Escritura ---------------------------------------------------------------------
    def insert_block(
        self,
        *,
        ip: str,
        reason: str,
        source: str,
        created_at: datetime,
        expires_at: Optional[datetime],
        sync_with_firewall: bool,
        trigger_offense_id: Optional[int],
        rule_id: Optional[str],
        firewall_id: Optional[str],
        reason_code: Optional[str],
        expires_at_epoch: Optional[int],
    ) -> Optional[int]:
        """Inserta un bloqueo nuevo en una sola transacción.

        Actualiza el perfil de la IP, desactiva bloqueos activos previos de
        la misma IP y devuelve el id del bloqueo creado.
        """

        with self._connection() as conn:
            self._touch_ip_profile(conn, ip, seen_at=created_at)
            conn.execute(
                """
                UPDATE blocks
                SET active = 0,
                    removed_at = COALESCE(removed_at, ?)
                WHERE ip = ? AND active = 1;
                """,
                (created_at.isoformat(), ip),
            )
            return insert_returning_id(
                conn,
                """
                INSERT INTO blocks (
                    ip, reason, source, created_at, expires_at, active, sync_with_firewall,
                    trigger_offense_id, rule_id, firewall_id, reason_code, expires_at_epoch
                )
                VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?);
                """,
                (
                    ip,
                    reason,
                    source,
                    created_at.isoformat(),
                    expires_at.isoformat() if expires_at else None,
                    int(sync_with_firewall),
                    trigger_offense_id,
                    rule_id,
                    firewall_id,
                    reason_code,
                    expires_at_epoch,
                ),
                self.backend,
            )

    def mark_removed(self, ip: str, *, removed_at: datetime) -> None:
        """Marca como inactivos los bloqueos de una IP."""

        with self._connection() as conn:
            conn.execute(
                "UPDATE blocks SET active = 0, removed_at = ? WHERE ip = ?;",
                (removed_at.isoformat(), ip),
            )

    def deactivate_entries(self, updates: Sequence[Tuple[str, int]]) -> None:
        """Desactiva bloqueos por id: cada tupla es ``(removed_at_iso, id)``.

        Propaga ``DatabaseError`` para que el llamador decida (p. ej. no
        abortar el arranque si la BD está bloqueada).
        """

        if not updates:
            return
        with self._connection() as conn:
            conn.executemany(
                """
                UPDATE blocks
                SET active = 0,
                    removed_at = COALESCE(removed_at, ?)
                WHERE id = ?;
                """,
                list(updates),
            )

    def reset_monthly_blocks(self, ip: str) -> None:
        with self._connection() as conn:
            conn.execute(
                "UPDATE ip_profiles SET blocks_count_month = 0 WHERE ip = ?;",
                (ip,),
            )

    def forget_inactive_ips(self, cutoff: datetime) -> List[str]:
        """Borra perfil, ofensas y bloqueos de IPs sin ofensas desde ``cutoff``."""

        with self._connection() as conn:
            rows = conn.execute(
                """
                SELECT ip FROM ip_profiles
                WHERE last_offense_at IS NULL OR last_offense_at < ?
                """,
                (cutoff.isoformat(),),
            ).fetchall()
            ips = [row[0] for row in rows if row[0]]
            if ips:
                placeholders = ",".join("?" * len(ips))
                conn.execute(f"DELETE FROM blocks WHERE ip IN ({placeholders});", ips)
                conn.execute(f"DELETE FROM offenses WHERE source_ip IN ({placeholders});", ips)
                conn.execute(f"DELETE FROM ip_profiles WHERE ip IN ({placeholders});", ips)
        return ips

    def delete_all(self) -> None:
        """Elimina todos los bloqueos. Propaga ``DatabaseError``."""

        with self._connection() as conn:
            conn.execute("DELETE FROM blocks;")

    # Lectura -------------------------------------------------------------------------
    def load_all(self) -> List[BlockEntry]:
        """Devuelve todos los bloqueos, más recientes primero."""

        with self._connection() as conn:
            rows = conn.execute(
                f"""
                SELECT {_BLOCK_FIELDS}
                FROM blocks
                ORDER BY created_at DESC;
                """
            ).fetchall()
        return [self._row_to_entry(row) for row in rows]

    def latest(self) -> Optional[BlockEntry]:
        with self._connection() as conn:
            row = conn.execute(
                f"""
                SELECT {_BLOCK_FIELDS}
                FROM blocks
                ORDER BY id DESC
                LIMIT 1;
                """
            ).fetchone()
        if not row:
            return None
        return self._row_to_entry(row)

    def count_since_id(self, last_id: int) -> int:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT COUNT(*) FROM blocks WHERE id > ?;",
                (last_id,),
            ).fetchone()
        return int(row[0]) if row else 0

    def counts_by_ip(
        self,
        *,
        since: Optional[datetime] = None,
        active_only: bool = False,
    ) -> Dict[str, int]:
        query = "SELECT ip, COUNT(*) FROM blocks"
        params: List[object] = []
        filters: List[str] = []
        if active_only:
            filters.append("active = 1")
            filters.append("(expires_at IS NULL OR expires_at > ?)")
            params.append(datetime.now(timezone.utc).isoformat())
        if since is not None:
            filters.append("created_at >= ?")
            params.append(since.isoformat())
        if filters:
            query += " WHERE " + " AND ".join(filters)
        query += " GROUP BY ip;"
        with self._connection() as conn:
            rows = conn.execute(query, params).fetchall()
        return {row[0]: int(row[1]) for row in rows if row and row[0]}

    # Ajustes ---------------------------------------------------------------------
    def load_settings(self) -> Dict[str, str]:
        """Carga los ajustes de bloqueo (claves ``block_*`` e ``ip_forget_days``)."""

        with self._connection() as conn:
            rows = conn.execute(
                "SELECT key, value FROM settings WHERE key LIKE ? OR key = 'ip_forget_days';",
                ("block_%",),
            ).fetchall()
        return {row[0]: row[1] for row in rows}

    def save_settings(
        self,
        *,
        default_duration_minutes: int,
        sync_interval_seconds: int,
        ip_forget_days: int,
    ) -> None:
        with self._connection() as conn:
            conn.execute(
                """
                INSERT INTO settings(key, value) VALUES('block_default_minutes', ?)
                ON CONFLICT(key) DO UPDATE SET value=excluded.value;
                """,
                (str(default_duration_minutes),),
            )
            conn.execute(
                """
                INSERT INTO settings(key, value) VALUES('block_sync_interval_seconds', ?)
                ON CONFLICT(key) DO UPDATE SET value=excluded.value;
                """,
                (str(sync_interval_seconds),),
            )
            conn.execute(
                """
                INSERT INTO settings(key, value) VALUES('ip_forget_days', ?)
                ON CONFLICT(key) DO UPDATE SET value=excluded.value;
                """,
                (str(ip_forget_days),),
            )


__all__ = ["BlockRepository"]
