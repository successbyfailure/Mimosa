"""Gestión de bloqueos de IPs sospechosas con persistencia en SQLite.

ARQUITECTURA: Este módulo está en migración a Clean Architecture.
- Modelos de dominio → mimosa.core.domain.block
- Repository → mimosa.core.repositories.block_repository
- Service (futuro) → mimosa.core.services.blocking_service

Ver MIGRATION_PLAN.md para detalles completos.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Callable, Dict, List, Optional
import ipaddress
import logging
import threading
from pathlib import Path

from mimosa.core.database import (
    DEFAULT_DB_PATH,
    DatabaseError,
    get_database,
)
from mimosa.core.storage import ensure_database

# Importar modelo de dominio desde nueva ubicación
from mimosa.core.domain.block import BlockEntry  # noqa: F401
from mimosa.core.protection import is_infrastructure_ip
from mimosa.core.repositories.block_repository import BlockRepository

logger = logging.getLogger(__name__)

# Re-export para backward compatibility
# TODO: Remover en versión 2.0.0
__all__ = ["BlockEntry", "BlockManager"]


def _normalize_datetime(dt: datetime) -> datetime:
    """Normaliza datetime a timezone-aware UTC si es naive."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _should_rebuild_sqlite(exc: Exception) -> bool:
    message = str(exc).lower()
    return "database disk image is malformed" in message or "file is not a database" in message


class BlockManager:
    """Registra y maneja bloqueos de direcciones IP.

    La información se persiste en SQLite y se mantiene sincronizada con el
    firewall remoto mediante ``sync_with_firewall``. No se asume la
    existencia de temporizadores en el firewall, por lo que las
    comprobaciones periódicas se realizan desde aquí.
    """

    def __init__(
        self,
        *,
        db_path: Path | str = DEFAULT_DB_PATH,
        default_duration_minutes: int = 60,
        sync_interval_seconds: int = 300,
        whitelist_checker: Callable[[str], bool] | None = None,
    ) -> None:
        self.db_path = ensure_database(db_path)
        self._db = get_database(db_path=self.db_path)
        # El repositorio comparte el punto único de conexión (_connection)
        # para que la transaccionalidad y los parches de tests sigan aplicando.
        self._repository = BlockRepository(
            self.db_path, connection_factory=lambda: self._connection()
        )
        self.default_duration_minutes = default_duration_minutes
        self.sync_interval_seconds = sync_interval_seconds
        self.ip_forget_days: int = 180
        self._blocks: Dict[str, BlockEntry] = {}
        self._history: List[BlockEntry] = []
        self._last_sync: Optional[datetime] = None
        self._whitelist_checker: Callable[[str], bool] | None = None
        self._lock = threading.Lock()  # Protección para acceso concurrente
        if whitelist_checker:
            self.set_whitelist_checker(whitelist_checker)
        self._load_state()
        self._load_settings()

    def _connection(self):
        return self._db.connect()

    # Persistencia y configuración -------------------------------------------------
    def _load_state(self) -> None:
        """Recupera el estado de bloqueos desde disco."""

        # Se construye el estado en locales y se publica bajo el lock de una
        # pieza: mutar self._blocks in situ rompería a los lectores
        # concurrentes (reset() puede llegar con la web en marcha).
        new_blocks: Dict[str, BlockEntry] = {}
        new_history: List[BlockEntry] = []
        now = datetime.now(timezone.utc)
        stale_entries: List[BlockEntry] = []
        seen_active_ips: set[str] = set()
        for entry in self._repository.load_all():
            is_expired = bool(entry.active and entry.expires_at and entry.expires_at <= now)
            is_duplicate_active = bool(entry.active and entry.ip in seen_active_ips)
            if is_expired or is_duplicate_active:
                entry.active = False
                if entry.removed_at is None:
                    entry.removed_at = entry.expires_at if is_expired and entry.expires_at else now
                if entry.id is not None:
                    stale_entries.append(entry)
            new_history.append(entry)
            if entry.active:
                new_blocks[entry.ip] = entry
                seen_active_ips.add(entry.ip)
        with self._lock:
            self._blocks = new_blocks
            self._history = new_history
        if stale_entries:
            updates = [
                ((entry.removed_at or now).isoformat(), entry.id)
                for entry in stale_entries
            ]
            try:
                self._repository.deactivate_entries(updates)
            except DatabaseError as exc:
                # El estado en memoria ya es correcto; sin esta limpieza la app
                # sigue defendiendo, así que no se aborta el arranque.
                logger.warning(
                    "No se pudo persistir la limpieza de %d bloqueos obsoletos "
                    "al cargar el estado (se reintentará en el próximo arranque): %s",
                    len(stale_entries),
                    exc,
                )

    def _load_settings(self) -> None:
        settings = self._repository.load_settings()
        if "block_default_minutes" in settings:
            self.default_duration_minutes = int(settings["block_default_minutes"])
        if "block_sync_interval_seconds" in settings:
            self.sync_interval_seconds = int(settings["block_sync_interval_seconds"])
        if "ip_forget_days" in settings:
            self.ip_forget_days = int(settings["ip_forget_days"])
        # Persist defaults if table is empty
        if not settings:
            self._persist_settings()

    def _persist_settings(self) -> None:
        self._repository.save_settings(
            default_duration_minutes=self.default_duration_minutes,
            sync_interval_seconds=self.sync_interval_seconds,
            ip_forget_days=self.ip_forget_days,
        )

    # Operaciones principales ------------------------------------------------------
    def add(
        self,
        ip: str,
        reason: str,
        duration_minutes: Optional[int] = None,
        *,
        source: str = "manual",
        sync_with_firewall: bool = True,
        trigger_offense_id: Optional[int] = None,
        rule_id: Optional[str] = None,
        firewall_id: Optional[str] = None,
        reason_code: Optional[str] = None,
    ) -> BlockEntry:
        """Añade un bloqueo en memoria y devuelve la entrada creada."""

        # Validar que sea una IP válida
        try:
            ipaddress.ip_address(ip)
        except ValueError as exc:
            logger.error(f"IP inválida rechazada: {ip} - {exc}")
            raise ValueError(f"IP inválida: {ip}") from exc

        now = datetime.now(timezone.utc)
        duration = duration_minutes if duration_minutes is not None else self.default_duration_minutes
        expires_at = (now + timedelta(minutes=duration)) if duration and duration > 0 else None
        expires_at_epoch = int(expires_at.timestamp()) if expires_at else None

        entry_id = self._repository.insert_block(
            ip=ip,
            reason=reason,
            source=source,
            created_at=now,
            expires_at=expires_at,
            sync_with_firewall=sync_with_firewall,
            trigger_offense_id=trigger_offense_id,
            rule_id=rule_id,
            firewall_id=firewall_id,
            reason_code=reason_code,
            expires_at_epoch=expires_at_epoch,
        )

        entry = BlockEntry(
            id=entry_id,
            ip=ip,
            reason=reason,
            created_at=now,
            expires_at=expires_at,
            source=source,
            sync_with_firewall=sync_with_firewall,
            trigger_offense_id=trigger_offense_id,
            rule_id=rule_id,
            firewall_id=firewall_id,
            reason_code=reason_code,
            expires_at_epoch=expires_at_epoch,
        )

        with self._lock:
            for existing in self._history:
                if existing.ip == ip and existing.active:
                    existing.active = False
                    if existing.removed_at is None:
                        existing.removed_at = now
            self._blocks[ip] = entry
            self._history.append(entry)

        logger.info(f"IP bloqueada: {ip} (razón: {reason}, fuente: {source}, duración: {duration}min)")
        return entry

    def remove(self, ip: str) -> None:
        """Marca un bloqueo como inactivo y lo elimina de la caché."""

        now = datetime.now(timezone.utc)
        self._repository.mark_removed(ip, removed_at=now)

        with self._lock:
            removed = self._blocks.pop(ip, None)
            # El orden de _history difiere entre carga (DESC) y runtime
            # (append), así que se elige por flag active, no por posición.
            for entry in self._history:
                if entry.ip == ip and entry.active:
                    entry.active = False
                    if entry.removed_at is None:
                        entry.removed_at = now

        if removed:
            logger.info(f"IP desbloqueada: {ip}")
        else:
            logger.warning(f"Intento de desbloquear IP no encontrada: {ip}")

    def purge_expired(self, *, firewall_gateway: "FirewallGateway" | None = None) -> List[BlockEntry]:
        """Elimina de la lista activa cualquier bloqueo caducado."""

        now = datetime.now(timezone.utc)
        expired: List[BlockEntry] = []

        with self._lock:
            for ip, entry in list(self._blocks.items()):
                if entry.expires_at and entry.expires_at <= now:
                    expired.append(entry)

        # Remover fuera del lock para evitar deadlock
        for entry in expired:
            self.remove(entry.ip)
            if firewall_gateway:
                firewall_gateway.unblock_ip(entry.ip)

        if expired:
            logger.info(f"Purgados {len(expired)} bloqueos expirados")

        return expired

    def get_active_block(self, ip: str) -> Optional[BlockEntry]:
        """Obtiene el bloqueo activo para una IP (thread-safe)."""
        with self._lock:
            return self._blocks.get(ip)

    def list(self, *, include_expired: bool = False) -> List[BlockEntry]:
        """Devuelve la lista de IPs bloqueadas ordenada por fecha."""

        self.purge_expired()
        with self._lock:
            entries = list(self._blocks.values()) if not include_expired else list(self._history)
        return sorted(entries, key=lambda entry: entry.created_at, reverse=True)

    def history(self) -> List[BlockEntry]:
        """Devuelve el historial completo de bloqueos (incluidos expirados)."""

        with self._lock:
            snapshot = list(self._history)
        return sorted(snapshot, key=lambda entry: entry.created_at, reverse=True)

    def latest(self) -> Optional[BlockEntry]:
        """Devuelve el último bloqueo registrado."""

        return self._repository.latest()

    def history_for_ip(self, ip: str) -> List[BlockEntry]:
        with self._lock:
            snapshot = list(self._history)
        return [entry for entry in snapshot if entry.ip == ip]

    def count_for_ip(self, ip: str) -> int:
        """Número total de bloqueos registrados para una IP."""

        return len(self.history_for_ip(ip))

    def count_for_ip_month(self, ip: str) -> int:
        """Número de bloqueos del último mes para una IP."""
        cutoff = datetime.now(timezone.utc) - timedelta(days=30)
        with self._lock:
            snapshot = list(self._history)
        return len([e for e in snapshot if e.ip == ip and _normalize_datetime(e.created_at) >= cutoff])

    def reset_monthly_blocks(self, ip: str) -> None:
        """Pone a cero el contador mensual de bloqueos para una IP (usado al desbloquear manualmente)."""
        self._repository.reset_monthly_blocks(ip)

    def forget_inactive_ips(self, inactive_days: int) -> List[str]:
        """Elimina completamente las IPs que no han ofendido en `inactive_days` días.

        Borra el perfil, el historial de ofensas y el historial de bloqueos.
        Returns list of forgotten IPs.
        """
        if inactive_days <= 0:
            return []
        cutoff = datetime.now(timezone.utc) - timedelta(days=inactive_days)
        ips = self._repository.forget_inactive_ips(cutoff)

        if ips:
            with self._lock:
                for ip in ips:
                    self._blocks.pop(ip, None)
                self._history = [e for e in self._history if e.ip not in set(ips)]
            logger.info("Eliminadas %d IPs inactivas (sin ofensas en %d días)", len(ips), inactive_days)
        return ips

    def count_all(self) -> int:
        """Número total de bloqueos registrados."""

        with self._lock:
            return len(self._history)

    def count_since_id(self, last_id: int) -> int:
        """Cuenta bloqueos con id mayor al especificado."""

        if last_id <= 0:
            return self.count_all()
        return self._repository.count_since_id(last_id)

    def count_since(self, since: datetime) -> int:
        """Cuenta bloqueos creados a partir de un instante dado."""

        since_normalized = _normalize_datetime(since)
        with self._lock:
            snapshot = list(self._history)
        return len([
            entry for entry in snapshot
            if _normalize_datetime(entry.created_at) >= since_normalized
        ])

    def counts_by_ip(
        self,
        *,
        since: Optional[datetime] = None,
        active_only: bool = False,
    ) -> Dict[str, int]:
        return self._repository.counts_by_ip(
            since=_normalize_datetime(since) if since is not None else None,
            active_only=active_only,
        )

    def recent_activity(self, limit: int = 20) -> List[Dict[str, object]]:
        """Historial combinado de altas y bajas de bloqueos."""

        with self._lock:
            snapshot = list(self._history)

        events: List[Dict[str, object]] = []
        for entry in snapshot:
            events.append(
                {
                    "ip": entry.ip,
                    "reason": entry.reason,
                    "source": entry.source,
                    "action": "añadido",
                    "at": entry.created_at,
                }
            )
            if entry.removed_at:
                events.append(
                    {
                        "ip": entry.ip,
                        "reason": entry.reason,
                        "source": entry.source,
                        "action": "eliminado",
                        "at": entry.removed_at,
                    }
                )

        events.sort(key=lambda item: item["at"], reverse=True)
        sliced = events[:limit]
        for item in sliced:
            item["at"] = item["at"].isoformat()
        return sliced

    def timeline(self, window: timedelta, *, bucket: str = "hour") -> List[Dict[str, str | int]]:
        """Devuelve recuentos de bloqueos agrupados por intervalo temporal."""

        cutoff = datetime.now(timezone.utc) - window
        format_map = {
            "day": "%Y-%m-%d",
            "hour": "%Y-%m-%d %H:00",
            "minute": "%Y-%m-%d %H:%M",
        }
        if bucket not in format_map:
            raise ValueError(f"Bucket desconocido: {bucket}")

        pattern = format_map[bucket]
        with self._lock:
            snapshot = list(self._history)
        grouped: Dict[str, int] = {}
        for entry in snapshot:
            created_at_normalized = _normalize_datetime(entry.created_at)
            if created_at_normalized < cutoff:
                continue
            grouped[created_at_normalized.strftime(pattern)] = grouped.get(created_at_normalized.strftime(pattern), 0) + 1

        return [
            {"bucket": bucket_label, "count": count}
            for bucket_label, count in sorted(grouped.items())
        ]

    def reset(self) -> None:
        """Elimina todos los bloqueos persistidos y reinicia la caché."""

        try:
            self._repository.delete_all()
        except DatabaseError as exc:
            if self._repository.backend == "sqlite" and _should_rebuild_sqlite(exc):
                Path(self.db_path).unlink(missing_ok=True)
                ensure_database(self.db_path)
                self._last_sync = None
                self._load_state()
                return
            raise
        self._last_sync = None
        self._load_state()

    # Sincronización con firewall --------------------------------------------------
    @property
    def last_sync_at(self) -> Optional[datetime]:
        """Momento (UTC) de la última sincronización completada con el firewall."""

        return self._last_sync

    def sync_with_firewall(self, gateway: "FirewallGateway", *, force: bool = False) -> Dict[str, List[str]]:
        """Sincroniza la base de datos con las entradas reales del firewall."""

        now = datetime.now(timezone.utc)
        if not force and self._last_sync and (now - self._last_sync).total_seconds() < self.sync_interval_seconds:
            return {"added": [], "removed": []}

        expired = self.purge_expired()
        # Instantánea bajo el lock: iterar self._blocks en vivo rompe con
        # «dictionary changed size during iteration» si una petición web
        # añade o quita bloqueos a la vez. protection_status() implica BD o
        # DNS y el lock no es reentrante, así que se evalúa fuera de él.
        with self._lock:
            blocks_snapshot = dict(self._blocks)

        desired_ips: set[str] = set()
        unknown_ips: set[str] = set()
        lifted: List[BlockEntry] = []
        for ip, entry in blocks_snapshot.items():
            if not entry.sync_with_firewall:
                continue
            status = self.protection_status(ip)
            if status is None:
                # Fail-safe doble: la IP ni se añade al firewall ni se retira
                # de él, y el bloqueo local se conserva tal cual.
                unknown_ips.add(ip)
            elif status:
                if (entry.source or "").startswith("rule:"):
                    lifted.append(entry)
            else:
                desired_ips.add(ip)

        firewall_entries = set(gateway.list_blocks())

        # Un bloqueo automático sobre una IP protegida se levanta: inactivo
        # en BD y memoria; del alias lo quita el barrido de huérfanos de más
        # abajo. Los bloqueos manuales no se levantan solos.
        for entry in lifted:
            logger.warning(
                "Levantado el bloqueo automático de la IP protegida %s "
                "(fuente: %s, razón: %s)",
                entry.ip,
                entry.source,
                entry.reason,
            )
            self.remove(entry.ip)

        added: List[str] = []
        removed: List[str] = []

        # Añadir los que faltan
        for ip in sorted(desired_ips - firewall_entries):
            entry = blocks_snapshot.get(ip)
            remaining_minutes: Optional[int] = None
            if entry and entry.expires_at:
                delta = entry.expires_at - now
                remaining_minutes = max(int(delta.total_seconds() // 60), 1)
            gateway.block_ip(ip, entry.reason if entry else "", duration_minutes=remaining_minutes)
            added.append(ip)
            if entry:
                entry.synced_at = now

        # Eliminar caducados o huérfanos (menos los que no se pudieron
        # comprobar: un error de whitelist no debe levantar ningún bloqueo)
        for ip in sorted(firewall_entries - desired_ips - unknown_ips):
            gateway.unblock_ip(ip)
            removed.append(ip)

        # Eliminar del firewall los expirados que seguimos teniendo en caché
        for entry in expired:
            if entry.ip in firewall_entries and entry.ip not in removed:
                gateway.unblock_ip(entry.ip)
                removed.append(entry.ip)

        self._last_sync = now
        self._persist_settings()
        return {"added": added, "removed": removed}

    def settings(self) -> Dict[str, int]:
        return {
            "default_duration_minutes": self.default_duration_minutes,
            "sync_interval_seconds": self.sync_interval_seconds,
            "ip_forget_days": self.ip_forget_days,
        }

    def set_whitelist_checker(self, checker: Callable[[str], bool]) -> None:
        self._whitelist_checker = checker

    def protection_status(self, ip: str) -> Optional[bool]:
        """Tri-estado de protección de una IP.

        ``True``: protegida (infraestructura propia o whitelist); nunca debe
        llegar al firewall. ``False``: no protegida. ``None``: la comprobación
        falló; fail-safe: no enviarla al firewall, pero tampoco levantar un
        bloqueo existente (podría ser un atacante real).

        No debe llamarse con ``self._lock`` tomado: la whitelist puede
        implicar BD o DNS (cacheado).
        """

        try:
            if is_infrastructure_ip(ip):
                return True
            if self._whitelist_checker is not None and self._whitelist_checker(ip):
                return True
            return False
        except Exception as exc:
            logger.error(f"Error verificando protección de {ip}: {exc}")
            return None

    def should_sync(self, ip: str) -> bool:
        with self._lock:
            entry = self._blocks.get(ip)
            if entry and not entry.sync_with_firewall:
                return False

        # Fail-safe: si la comprobación falla (None), NO sincronizar
        return self.protection_status(ip) is False

    def update_settings(self, *, default_duration_minutes: Optional[int] = None, sync_interval_seconds: Optional[int] = None, ip_forget_days: Optional[int] = None) -> None:
        if default_duration_minutes is not None:
            self.default_duration_minutes = default_duration_minutes
        if sync_interval_seconds is not None:
            self.sync_interval_seconds = sync_interval_seconds
        if ip_forget_days is not None:
            self.ip_forget_days = ip_forget_days
        self._persist_settings()


__all__ = ["BlockManager", "BlockEntry"]
