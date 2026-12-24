"""Repository de persistencia de ofensas, perfiles de IP y whitelist.

Encapsula todo el SQL que antes vivía en ``OffenseStore``. No conoce la
web, los gateways ni el enriquecimiento externo: cuando necesita
metadatos para crear un perfil de IP nuevo invoca el ``metadata_provider``
que le inyecta el llamador (por defecto, sin metadatos).
"""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from mimosa.core.database import (
    DEFAULT_DB_PATH,
    DatabaseError,
    get_database,
    insert_returning_id,
)
from mimosa.core.domain.offense import IpProfile, OffenseRecord, WhitelistEntry
from mimosa.core.storage import ensure_database

import json

_OFFENSE_FIELDS = (
    "id, source_ip, description, severity, host, path, user_agent, context, "
    "plugin, event_id, event_type, method, status_code, protocol, src_port, "
    "dst_ip, dst_port, firewall_id, rule_id, tags, ingested_at, created_at, "
    "created_at_epoch"
)
_IP_PROFILE_FIELDS = (
    "ip, geo, whois, reverse_dns, first_seen, last_seen, enriched_at, "
    "offenses_count, blocks_count, ip_type, ip_type_confidence, ip_type_source, "
    "ip_type_provider, isp, org, asn, is_proxy, is_mobile, is_hosting, "
    "last_offense_at, last_block_at, country_code, risk_score, labels, "
    "enriched_source"
)

_INSERT_OFFENSE_SQL = """
    INSERT INTO offenses
        (
            source_ip, description, severity, host, path, user_agent, context,
            plugin, event_id, event_type, method, status_code, protocol,
            src_port, dst_ip, dst_port, firewall_id, rule_id, tags,
            ingested_at, created_at, created_at_epoch
        )
    VALUES
        (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
"""


def parse_iso_datetime(value: object | None) -> Optional[datetime]:
    """Parsea un ISO 8601 tolerante con ``Z``; devuelve None si no es válido."""

    if value is None:
        return None
    if isinstance(value, datetime):
        return value
    if isinstance(value, str) and value.endswith("Z"):
        value = value.replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None


class OffenseRepository:
    """Operaciones de persistencia para ofensas, perfiles de IP y whitelist.

    ``connection_factory`` permite compartir el punto único de conexión del
    llamador (p. ej. ``OffenseStore._connection``). ``metadata_provider``
    recibe una IP y devuelve los metadatos enriquecidos a persistir cuando
    se crea un perfil nuevo.
    """

    def __init__(
        self,
        db_path: Path | str = DEFAULT_DB_PATH,
        *,
        connection_factory: Optional[Callable[[], object]] = None,
        metadata_provider: Optional[Callable[[str], Dict[str, object]]] = None,
    ) -> None:
        self.db_path = ensure_database(db_path)
        self._db = get_database(db_path=self.db_path)
        self._connect = connection_factory or self._db.connect
        self._metadata_provider = metadata_provider or (lambda ip: {})

    @property
    def backend(self) -> str:
        return self._db.backend

    def _connection(self):
        return self._connect()

    # Conversión filas <-> dominio -------------------------------------------------
    def _row_to_offense(self, row: tuple) -> OffenseRecord:
        context = json.loads(row[7]) if row[7] else None
        ingested_at = parse_iso_datetime(row[20])
        created_at = parse_iso_datetime(row[21]) or datetime.now(timezone.utc)
        return OffenseRecord(
            id=row[0],
            source_ip=row[1],
            description=row[2],
            severity=row[3],
            host=row[4],
            path=row[5],
            user_agent=row[6],
            context=context,
            plugin=row[8],
            event_id=row[9],
            event_type=row[10],
            method=row[11],
            status_code=row[12],
            protocol=row[13],
            src_port=row[14] if row[14] is not None else None,
            dst_ip=row[15],
            dst_port=row[16] if row[16] is not None else None,
            firewall_id=row[17],
            rule_id=row[18],
            tags=row[19],
            ingested_at=ingested_at,
            created_at=created_at,
            created_at_epoch=row[22] if row[22] is not None else None,
        )

    def _row_to_profile(self, row: tuple) -> IpProfile:
        return IpProfile(
            ip=row[0],
            geo=row[1],
            whois=row[2],
            reverse_dns=row[3],
            first_seen=datetime.fromisoformat(row[4]),
            last_seen=datetime.fromisoformat(row[5]),
            enriched_at=datetime.fromisoformat(row[6]) if row[6] else None,
            offenses=int(row[7]) if row[7] is not None else 0,
            blocks=int(row[8]) if row[8] is not None else 0,
            # Campos de clasificación
            ip_type=row[9] if len(row) > 9 else None,
            ip_type_confidence=float(row[10]) if len(row) > 10 and row[10] is not None else None,
            ip_type_source=row[11] if len(row) > 11 else None,
            ip_type_provider=row[12] if len(row) > 12 else None,
            isp=row[13] if len(row) > 13 else None,
            org=row[14] if len(row) > 14 else None,
            asn=row[15] if len(row) > 15 else None,
            is_proxy=bool(row[16]) if len(row) > 16 and row[16] is not None else False,
            is_mobile=bool(row[17]) if len(row) > 17 and row[17] is not None else False,
            is_hosting=bool(row[18]) if len(row) > 18 and row[18] is not None else False,
            last_offense_at=parse_iso_datetime(row[19]) if len(row) > 19 else None,
            last_block_at=parse_iso_datetime(row[20]) if len(row) > 20 else None,
            country_code=row[21] if len(row) > 21 else None,
            risk_score=float(row[22]) if len(row) > 22 and row[22] is not None else None,
            labels=row[23] if len(row) > 23 else None,
            enriched_source=row[24] if len(row) > 24 else None,
        )

    # Perfil de IP -------------------------------------------------------------------
    def _touch_ip_profile(
        self,
        conn,
        ip: str,
        *,
        seen_at: datetime,
        increment_offenses: int = 0,
    ) -> None:
        seen_at_iso = seen_at.isoformat()
        if increment_offenses > 0:
            updated = conn.execute(
                """
                UPDATE ip_profiles
                SET last_seen = ?,
                    last_offense_at = CASE
                        WHEN last_offense_at IS NULL OR last_offense_at < ? THEN ?
                        ELSE last_offense_at
                    END,
                    offenses_count = COALESCE(offenses_count, 0) + ?
                WHERE ip = ?;
                """,
                (
                    seen_at_iso,
                    seen_at_iso,
                    seen_at_iso,
                    increment_offenses,
                    ip,
                ),
            ).rowcount
        else:
            updated = conn.execute(
                "UPDATE ip_profiles SET last_seen = ? WHERE ip = ?;",
                (seen_at_iso, ip),
            ).rowcount
        if updated:
            return

        metadata = self._metadata_provider(ip)
        try:
            conn.execute(
                """
                INSERT INTO ip_profiles (
                    ip, geo, whois, reverse_dns, first_seen, last_seen, enriched_at,
                    ip_type, ip_type_confidence, ip_type_source, ip_type_provider,
                    isp, org, asn, is_proxy, is_mobile, is_hosting, offenses_count,
                    blocks_count, last_offense_at, last_block_at, country_code,
                    risk_score, labels, enriched_source
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    ip,
                    metadata.get("geo"),
                    metadata.get("whois"),
                    metadata.get("reverse_dns"),
                    seen_at_iso,
                    seen_at_iso,
                    seen_at_iso,
                    metadata.get("ip_type"),
                    metadata.get("ip_type_confidence"),
                    metadata.get("ip_type_source"),
                    metadata.get("ip_type_provider"),
                    metadata.get("isp"),
                    metadata.get("org"),
                    metadata.get("asn"),
                    1 if metadata.get("is_proxy") else 0,
                    1 if metadata.get("is_mobile") else 0,
                    1 if metadata.get("is_hosting") else 0,
                    increment_offenses,
                    0,
                    seen_at_iso if increment_offenses > 0 else None,
                    None,
                    metadata.get("country_code"),
                    metadata.get("risk_score"),
                    metadata.get("labels"),
                    metadata.get("enriched_source"),
                ),
            )
        except DatabaseError as exc:
            # Carrera esperable bajo alta concurrencia: otro hilo insertó antes.
            error_text = str(exc).lower()
            if "unique" not in error_text and "duplicate key" not in error_text:
                raise
            if increment_offenses > 0:
                conn.execute(
                    """
                    UPDATE ip_profiles
                    SET last_seen = ?,
                        last_offense_at = CASE
                            WHEN last_offense_at IS NULL OR last_offense_at < ? THEN ?
                            ELSE last_offense_at
                        END,
                        offenses_count = COALESCE(offenses_count, 0) + ?
                    WHERE ip = ?;
                    """,
                    (
                        seen_at_iso,
                        seen_at_iso,
                        seen_at_iso,
                        increment_offenses,
                        ip,
                    ),
                )
            else:
                conn.execute(
                    "UPDATE ip_profiles SET last_seen = ? WHERE ip = ?;",
                    (seen_at_iso, ip),
                )

    def touch_ip_profile(
        self,
        ip: str,
        *,
        seen_at: datetime,
        increment_offenses: int = 0,
    ) -> None:
        """Garantiza que existe el perfil de la IP y actualiza last_seen."""

        with self._connection() as conn:
            self._touch_ip_profile(conn, ip, seen_at=seen_at, increment_offenses=increment_offenses)

    # Escritura de ofensas -----------------------------------------------------------
    def insert_offense(
        self,
        *,
        source_ip: str,
        description: str,
        severity: str,
        host: Optional[str],
        path: Optional[str],
        user_agent: Optional[str],
        context_json: Optional[str],
        fields: Dict[str, object],
        ingested_at: datetime,
        created_at: datetime,
    ) -> Optional[int]:
        """Inserta una ofensa y su toque de perfil en una sola transacción."""

        with self._connection() as conn:
            self._touch_ip_profile(
                conn,
                source_ip,
                seen_at=created_at,
                increment_offenses=1,
            )
            return insert_returning_id(
                conn,
                _INSERT_OFFENSE_SQL,
                (
                    source_ip,
                    description,
                    severity,
                    host,
                    path,
                    user_agent,
                    context_json,
                    fields.get("plugin"),
                    fields.get("event_id"),
                    fields.get("event_type"),
                    fields.get("method"),
                    fields.get("status_code"),
                    fields.get("protocol"),
                    fields.get("src_port"),
                    fields.get("dst_ip"),
                    fields.get("dst_port"),
                    fields.get("firewall_id"),
                    fields.get("rule_id"),
                    fields.get("tags"),
                    ingested_at.isoformat(),
                    created_at.isoformat(),
                    int(created_at.timestamp()),
                ),
                self.backend,
            )

    def insert_many(
        self, prepared: Sequence[Tuple[tuple, str, datetime]]
    ) -> None:
        """Inserta en bloque ofensas ya normalizadas en una sola transacción.

        Cada elemento es ``(fila, source_ip, created_at)``: la fila con el
        orden de columnas del INSERT y los datos para tocar el perfil.
        """

        with self._connection() as conn:
            rows = []
            for row, source_ip, created_at in prepared:
                self._touch_ip_profile(
                    conn,
                    source_ip,
                    seen_at=created_at,
                    increment_offenses=1,
                )
                rows.append(row)

            conn.executemany(_INSERT_OFFENSE_SQL, rows)

    # Lectura de ofensas ---------------------------------------------------------------
    def list_recent(self, limit: int = 50) -> List[OffenseRecord]:
        with self._connection() as conn:
            rows = conn.execute(
                f"""
                SELECT {_OFFENSE_FIELDS}
                FROM offenses
                ORDER BY created_at DESC
                LIMIT ?;
                """,
                (limit,),
            ).fetchall()
        return [self._row_to_offense(row) for row in rows]

    def latest(self) -> Optional[OffenseRecord]:
        with self._connection() as conn:
            row = conn.execute(
                f"""
                SELECT {_OFFENSE_FIELDS}
                FROM offenses
                ORDER BY id DESC
                LIMIT 1;
                """
            ).fetchone()
        if not row:
            return None
        return self._row_to_offense(row)

    def list_recent_by_description_prefix(
        self, prefix: str, limit: int = 50
    ) -> List[OffenseRecord]:
        pattern = f"{prefix}%"
        with self._connection() as conn:
            rows = conn.execute(
                f"""
                SELECT {_OFFENSE_FIELDS}
                FROM offenses
                WHERE description LIKE ?
                ORDER BY created_at DESC
                LIMIT ?;
                """,
                (pattern, limit),
            ).fetchall()
        return [self._row_to_offense(row) for row in rows]

    def count_by_description_prefix_since(self, prefix: str, since: datetime) -> int:
        pattern = f"{prefix}%"
        with self._connection() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*)
                FROM offenses
                WHERE description LIKE ? AND created_at >= ?;
                """,
                (pattern, since.isoformat()),
            ).fetchone()
        return int(row[0]) if row else 0

    def last_seen_by_description_prefix(self, prefix: str) -> Optional[datetime]:
        pattern = f"{prefix}%"
        with self._connection() as conn:
            row = conn.execute(
                """
                SELECT MAX(created_at)
                FROM offenses
                WHERE description LIKE ?;
                """,
                (pattern,),
            ).fetchone()
        if not row or not row[0]:
            return None
        return parse_iso_datetime(row[0])

    def list_by_ip(self, ip: str, limit: int = 50) -> List[OffenseRecord]:
        with self._connection() as conn:
            rows = conn.execute(
                f"""
                SELECT {_OFFENSE_FIELDS}
                FROM offenses
                WHERE source_ip = ?
                ORDER BY created_at DESC
                LIMIT ?;
                """,
                (ip, limit),
            ).fetchall()
        return [self._row_to_offense(row) for row in rows]

    def count_all(self) -> int:
        with self._connection() as conn:
            row = conn.execute("SELECT COUNT(*) FROM offenses;").fetchone()
        return int(row[0]) if row else 0

    def count_since_id(self, last_id: int) -> int:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT COUNT(*) FROM offenses WHERE id > ?;",
                (last_id,),
            ).fetchone()
        return int(row[0]) if row else 0

    def counts_by_plugin_since_id(self, last_id: int = 0) -> tuple[Dict[str, int], int]:
        """Cuenta ofensas por plugin con id mayor al dado.

        Devuelve ``(recuentos, id máximo visto)``. Pensado para mantener un
        acumulado incremental (p. ej. /metrics) sin recorrer la tabla entera
        en cada llamada: la primera pasada agrega con el índice y las
        siguientes leen solo las filas nuevas por clave primaria y agregan
        aquí (con ``WHERE id > ? GROUP BY plugin`` SQLite elige el índice de
        plugin y recorre la tabla entera igualmente). Las filas sin plugin
        cuentan como ``unknown``.
        """

        counts: Dict[str, int] = {}
        max_id = last_id
        with self._connection() as conn:
            if last_id <= 0:
                rows = conn.execute(
                    """
                    SELECT plugin, COUNT(*), MAX(id)
                    FROM offenses
                    GROUP BY plugin;
                    """
                ).fetchall()
                for plugin, count, group_max_id in rows:
                    label = plugin or "unknown"
                    counts[label] = counts.get(label, 0) + int(count)
                    if group_max_id is not None and int(group_max_id) > max_id:
                        max_id = int(group_max_id)
            else:
                rows = conn.execute(
                    "SELECT id, plugin FROM offenses WHERE id > ?;",
                    (last_id,),
                ).fetchall()
                for row_id, plugin in rows:
                    label = plugin or "unknown"
                    counts[label] = counts.get(label, 0) + 1
                    if int(row_id) > max_id:
                        max_id = int(row_id)
        return counts, max_id

    def database_size_bytes(self) -> Optional[int]:
        """Tamaño del fichero SQLite en bytes; None con otros backends."""

        if self.backend != "sqlite":
            return None
        try:
            return os.stat(self.db_path).st_size
        except OSError:
            return None

    def count_by_ip(self, ip: str) -> int:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT COUNT(*) FROM offenses WHERE source_ip = ?;", (ip,)
            ).fetchone()
        return int(row[0]) if row else 0

    def count_since(self, since: datetime) -> int:
        with self._connection() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*)
                FROM offenses
                WHERE created_at >= ?;
                """,
                (since.isoformat(),),
            ).fetchone()
        return int(row[0]) if row else 0

    def count_by_ip_since(self, ip: str, since: datetime) -> int:
        with self._connection() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*)
                FROM offenses
                WHERE source_ip = ? AND created_at >= ?;
                """,
                (ip, since.isoformat()),
            ).fetchone()
        return int(row[0]) if row else 0

    def purge_old_offenses(
        self,
        *,
        retention_days: int,
        exempt_min_blocks: int = 4,
        batch_size: int = 10_000,
    ) -> int:
        """Borra por lotes las ofensas más antiguas que la retención.

        Las IPs con ``exempt_min_blocks`` o más bloqueos acumulados
        (``ip_profiles.blocks_count``, los «atacantes habituales») quedan
        exentas: sus ofensas se conservan aunque superen la retención. Con
        ``exempt_min_blocks <= 0`` no se exime a ninguna IP. Cada lote va en
        su propia transacción para no retener el bloqueo de escritura de
        SQLite durante todo el borrado. Devuelve el total de filas borradas.
        """

        if retention_days <= 0:
            return 0
        cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
        batch_size = max(int(batch_size), 1)

        exempt_clause = ""
        params: tuple = (cutoff.isoformat(),)
        if exempt_min_blocks > 0:
            exempt_clause = (
                "\n                      AND source_ip NOT IN ("
                "SELECT ip FROM ip_profiles"
                " WHERE COALESCE(blocks_count, 0) >= ?)"
            )
            params += (exempt_min_blocks,)
        params += (batch_size,)
        query = f"""
                DELETE FROM offenses
                WHERE id IN (
                    SELECT id
                    FROM offenses
                    WHERE created_at < ?{exempt_clause}
                    LIMIT ?
                );
                """

        total = 0
        while True:
            with self._connection() as conn:
                deleted = max(conn.execute(query, params).rowcount or 0, 0)
            total += deleted
            if deleted < batch_size:
                break
        return total

    def offense_counts_by_ip(self, since: Optional[datetime] = None) -> Dict[str, int]:
        query = "SELECT source_ip, COUNT(*) FROM offenses"
        params: tuple = ()
        if since is not None:
            query += " WHERE created_at >= ?"
            params = (since.isoformat(),)
        query += " GROUP BY source_ip;"
        with self._connection() as conn:
            rows = conn.execute(query, params).fetchall()
        return {row[0]: int(row[1]) for row in rows if row and row[0]}

    def offense_counts_by_ip_freshness(self, since: datetime) -> Dict[str, int]:
        since_value = since.isoformat()
        with self._connection() as conn:
            row = conn.execute(
                """
                SELECT
                    COALESCE(SUM(CASE WHEN p.first_seen IS NULL OR p.first_seen >= ? THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN p.first_seen IS NOT NULL AND p.first_seen < ? THEN 1 ELSE 0 END), 0)
                FROM offenses o
                LEFT JOIN ip_profiles p ON p.ip = o.source_ip
                WHERE o.created_at >= ?;
                """,
                (since_value, since_value, since_value),
            ).fetchone()
        if not row:
            return {"new": 0, "known": 0}
        return {"new": int(row[0] or 0), "known": int(row[1] or 0)}

    def timeline(self, window: timedelta, *, bucket: str = "hour") -> List[Dict[str, str | int]]:
        cutoff = datetime.now(timezone.utc) - window
        with self._connection() as conn:
            if self.backend == "postgres":
                format_map = {
                    "day": "YYYY-MM-DD",
                    "hour": "YYYY-MM-DD HH24:00",
                    "minute": "YYYY-MM-DD HH24:MI",
                }
                if bucket not in format_map:
                    raise ValueError(f"Bucket desconocido: {bucket}")
                bucket_sql = {
                    "day": "to_char(date_trunc('day', created_at::timestamptz), 'YYYY-MM-DD')",
                    "hour": "to_char(date_trunc('hour', created_at::timestamptz), 'YYYY-MM-DD HH24:00')",
                    "minute": "to_char(date_trunc('minute', created_at::timestamptz), 'YYYY-MM-DD HH24:MI')",
                }[bucket]
                rows = conn.execute(
                    f"""
                    SELECT {bucket_sql} AS bucket, COUNT(*)
                    FROM offenses
                    WHERE created_at >= ?
                    GROUP BY 1
                    ORDER BY 1 ASC;
                    """,
                    (cutoff.isoformat(),),
                ).fetchall()
            else:
                format_map = {
                    "day": "%Y-%m-%d",
                    "hour": "%Y-%m-%d %H:00",
                    "minute": "%Y-%m-%d %H:%M",
                }
                if bucket not in format_map:
                    raise ValueError(f"Bucket desconocido: {bucket}")
                strftime_pattern = format_map[bucket]
                rows = conn.execute(
                    """
                    SELECT strftime(?, created_at) AS bucket, COUNT(*)
                    FROM offenses
                    WHERE created_at >= ?
                    GROUP BY bucket
                    ORDER BY bucket ASC;
                    """,
                    (strftime_pattern, cutoff.isoformat()),
                ).fetchall()

        return [{"bucket": row[0], "count": int(row[1])} for row in rows]

    def count_by_ip_type(self) -> Dict[str, int]:
        with self._connection() as conn:
            rows = conn.execute(
                """
                SELECT COALESCE(ip_type, 'unknown') as ip_type, COUNT(*) as count
                FROM ip_profiles
                GROUP BY ip_type
                ORDER BY count DESC;
                """
            ).fetchall()
        return {row[0]: int(row[1]) for row in rows if row}

    def reaction_time_rows(self, cutoff: Optional[datetime] = None) -> List[tuple]:
        """Bloqueos automáticos con la fecha de su ofensa más reciente.

        Devuelve filas ``(block_id, ip, block_created, offense_created)``.
        """

        with self._connection() as conn:
            if cutoff:
                return conn.execute(
                    """
                    SELECT
                        b.id as block_id,
                        b.ip,
                        b.created_at as block_created,
                        (
                            SELECT o.created_at
                            FROM offenses o
                            WHERE o.source_ip = b.ip
                              AND o.created_at <= b.created_at
                            ORDER BY o.created_at DESC
                            LIMIT 1
                        ) as offense_created
                    FROM blocks b
                    WHERE b.source != 'manual'
                      AND b.created_at >= ?
                    ORDER BY b.created_at DESC
                    """,
                    (cutoff.isoformat(),),
                ).fetchall()
            return conn.execute(
                """
                SELECT
                    b.id as block_id,
                    b.ip,
                    b.created_at as block_created,
                    (
                        SELECT o.created_at
                        FROM offenses o
                        WHERE o.source_ip = b.ip
                          AND o.created_at <= b.created_at
                        ORDER BY o.created_at DESC
                        LIMIT 1
                    ) as offense_created
                FROM blocks b
                WHERE b.source != 'manual'
                ORDER BY b.created_at DESC
                """
            ).fetchall()

    # Perfiles de IP -------------------------------------------------------------------
    def list_ip_profiles(self, limit: int = 100) -> List[IpProfile]:
        with self._connection() as conn:
            rows = conn.execute(
                f"""
                SELECT {_IP_PROFILE_FIELDS}
                FROM ip_profiles
                ORDER BY last_seen DESC
                LIMIT ?;
                """,
                (limit,),
            ).fetchall()
        return [self._row_to_profile(row) for row in rows]

    def search_ip_profiles(self, needle: str, limit: int = 100) -> List[IpProfile]:
        """Busca perfiles por IP, DNS inverso, geo o metadatos básicos.

        ``needle`` debe venir ya normalizado (minúsculas, sin espacios).
        """

        like = f"%{needle}%"
        startswith = f"{needle}%"
        with self._connection() as conn:
            rows = conn.execute(
                f"""
                SELECT {_IP_PROFILE_FIELDS}
                FROM ip_profiles
                WHERE lower(ip) LIKE ?
                   OR lower(COALESCE(reverse_dns, '')) LIKE ?
                   OR lower(COALESCE(geo, '')) LIKE ?
                   OR lower(COALESCE(ip_type, '')) LIKE ?
                   OR lower(COALESCE(isp, '')) LIKE ?
                   OR lower(COALESCE(org, '')) LIKE ?
                   OR lower(COALESCE(asn, '')) LIKE ?
                   OR lower(COALESCE(country_code, '')) LIKE ?
                ORDER BY
                    CASE
                        WHEN lower(ip) = ? THEN 0
                        WHEN lower(ip) LIKE ? THEN 1
                        ELSE 2
                    END,
                    last_seen DESC
                LIMIT ?;
                """,
                (
                    like,
                    like,
                    like,
                    like,
                    like,
                    like,
                    like,
                    like,
                    needle,
                    startswith,
                    limit,
                ),
            ).fetchall()
        return [self._row_to_profile(row) for row in rows]

    def count_ip_profiles(self) -> int:
        with self._connection() as conn:
            row = conn.execute("SELECT COUNT(*) FROM ip_profiles;").fetchone()
        return int(row[0]) if row else 0

    def offense_window_by_ip(self, ip: str) -> tuple[Optional[datetime], Optional[datetime]]:
        with self._connection() as conn:
            row = conn.execute(
                """
                SELECT MIN(created_at), MAX(created_at)
                FROM offenses
                WHERE source_ip = ?;
                """,
                (ip,),
            ).fetchone()
        if not row:
            return None, None
        return parse_iso_datetime(row[0]), parse_iso_datetime(row[1])

    def get_ip_profile(self, ip: str) -> Optional[IpProfile]:
        with self._connection() as conn:
            row = conn.execute(
                f"""
                SELECT {_IP_PROFILE_FIELDS}
                FROM ip_profiles
                WHERE ip = ?
                LIMIT 1;
                """,
                (ip,),
            ).fetchone()
        if not row:
            return None
        return self._row_to_profile(row)

    def get_ip_profiles_by_ips(self, ips: Iterable[str]) -> Dict[str, IpProfile]:
        items = [ip for ip in ips if ip]
        if not items:
            return {}
        profiles: Dict[str, IpProfile] = {}
        chunk_size = 200
        with self._connection() as conn:
            for start in range(0, len(items), chunk_size):
                chunk = items[start : start + chunk_size]
                placeholders = ", ".join(["?"] * len(chunk))
                rows = conn.execute(
                    f"""
                    SELECT {_IP_PROFILE_FIELDS}
                    FROM ip_profiles
                    WHERE ip IN ({placeholders});
                    """,
                    chunk,
                ).fetchall()
                for row in rows:
                    profile = self._row_to_profile(row)
                    profiles[profile.ip] = profile
        return profiles

    def offense_counts_total_by_ip(self) -> Dict[str, int]:
        with self._connection() as conn:
            rows = conn.execute(
                """
                SELECT ip, offenses_count
                FROM ip_profiles
                WHERE COALESCE(offenses_count, 0) > 0;
                """
            ).fetchall()
        return {row[0]: int(row[1]) for row in rows if row and row[0]}

    def block_counts_total_by_ip(self) -> Dict[str, int]:
        with self._connection() as conn:
            rows = conn.execute(
                """
                SELECT ip, blocks_count
                FROM ip_profiles
                WHERE COALESCE(blocks_count, 0) > 0;
                """
            ).fetchall()
        return {row[0]: int(row[1]) for row in rows if row and row[0]}

    def upsert_ip_profile(self, ip: str, metadata: Dict[str, object], *, now: datetime) -> None:
        """Inserta o actualiza los metadatos enriquecidos de una IP."""

        with self._connection() as conn:
            conn.execute(
                """
                INSERT INTO ip_profiles (
                    ip, geo, whois, reverse_dns, first_seen, last_seen, enriched_at,
                    ip_type, ip_type_confidence, ip_type_source, ip_type_provider,
                    isp, org, asn, is_proxy, is_mobile, is_hosting,
                    country_code, risk_score, labels, enriched_source
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    geo=excluded.geo,
                    whois=excluded.whois,
                    reverse_dns=excluded.reverse_dns,
                    last_seen=excluded.last_seen,
                    enriched_at=excluded.enriched_at,
                    ip_type=excluded.ip_type,
                    ip_type_confidence=excluded.ip_type_confidence,
                    ip_type_source=excluded.ip_type_source,
                    ip_type_provider=excluded.ip_type_provider,
                    isp=excluded.isp,
                    org=excluded.org,
                    asn=excluded.asn,
                    is_proxy=excluded.is_proxy,
                    is_mobile=excluded.is_mobile,
                    is_hosting=excluded.is_hosting,
                    country_code=excluded.country_code,
                    risk_score=excluded.risk_score,
                    labels=excluded.labels,
                    enriched_source=excluded.enriched_source
                ;
                """,
                (
                    ip,
                    metadata.get("geo"),
                    metadata.get("whois"),
                    metadata.get("reverse_dns"),
                    now.isoformat(),
                    now.isoformat(),
                    now.isoformat(),
                    metadata.get("ip_type"),
                    metadata.get("ip_type_confidence"),
                    metadata.get("ip_type_source"),
                    metadata.get("ip_type_provider"),
                    metadata.get("isp"),
                    metadata.get("org"),
                    metadata.get("asn"),
                    1 if metadata.get("is_proxy") else 0,
                    1 if metadata.get("is_mobile") else 0,
                    1 if metadata.get("is_hosting") else 0,
                    metadata.get("country_code"),
                    metadata.get("risk_score"),
                    metadata.get("labels"),
                    metadata.get("enriched_source"),
                ),
            )

    # Whitelist -----------------------------------------------------------------------
    def add_whitelist(self, cidr: str, note: Optional[str], *, created_at: datetime) -> Optional[int]:
        with self._connection() as conn:
            return insert_returning_id(
                conn,
                """
                INSERT INTO whitelist (cidr, note, created_at)
                VALUES (?, ?, ?);
                """,
                (cidr, note, created_at.isoformat()),
                self.backend,
            )

    def list_whitelist(self) -> List[WhitelistEntry]:
        with self._connection() as conn:
            rows = conn.execute(
                """
                SELECT id, cidr, note, created_at
                FROM whitelist
                ORDER BY created_at DESC;
                """
            ).fetchall()
        return [
            WhitelistEntry(
                id=row[0], cidr=row[1], note=row[2], created_at=datetime.fromisoformat(row[3])
            )
            for row in rows
        ]

    def delete_whitelist(self, entry_id: int) -> None:
        with self._connection() as conn:
            conn.execute("DELETE FROM whitelist WHERE id = ?;", (entry_id,))

    # Mantenimiento ---------------------------------------------------------------------
    def delete_offenses_and_profiles(self) -> None:
        """Vacía ofensas y perfiles. Propaga ``DatabaseError``."""

        with self._connection() as conn:
            conn.execute("DELETE FROM offenses;")
            conn.execute("DELETE FROM ip_profiles;")


__all__ = ["OffenseRepository", "parse_iso_datetime"]
