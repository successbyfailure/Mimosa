"""Persistencia local de ofensas y metadatos de IPs en SQLite.

Este módulo proporciona una capa sencilla para almacenar ofensas
generadas por los distintos módulos de Mimosa en una base de datos
SQLite local. Amplía la funcionalidad previa incorporando un catálogo de
IPs enriquecidas, listas blancas y utilidades para correlacionar
bloqueos.

ARQUITECTURA: Este módulo está en migración a Clean Architecture.
- Modelos de dominio → mimosa.core.domain.offense
- Repository → mimosa.core.repositories.offense_repository
- Service (futuro) → mimosa.core.services.offense_service

OffenseStore conserva su API pública y la lógica de enriquecimiento
(GeoIP, clasificación de IPs); la persistencia vive en OffenseRepository.

Ver MIGRATION_PLAN.md para detalles completos.
"""
from __future__ import annotations

import ipaddress
import json
import os
import socket
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional

import httpx
from urllib.parse import urlparse, urlunparse
from mimosa.core.database import (
    DEFAULT_DB_PATH,
    DatabaseError,
    get_database,
)
from mimosa.core.storage import ensure_database

# Importar modelos de dominio desde nueva ubicación
from mimosa.core.domain.offense import (  # noqa: F401
    OffenseRecord,
    IpProfile,
    WhitelistEntry,
)
from mimosa.core.repositories.offense_repository import (
    OffenseRepository,
    parse_iso_datetime,
)

# Importar clasificador de IPs
from mimosa.core.ip_classification import IpClassifier
from mimosa.core.protection import DnsWhitelistCache

# Re-export para backward compatibility (TODO: Remover en 2.0.0)
__all__ = ["OffenseRecord", "IpProfile", "WhitelistEntry", "OffenseStore"]


def _should_rebuild_sqlite(exc: Exception) -> bool:
    """Determina si merece reconstruir SQLite por posible corrupción real."""

    message = str(exc).lower()
    return "database disk image is malformed" in message or "file is not a database" in message


class OffenseStore:
    """Almacena y recupera ofensas desde SQLite."""

    def __init__(self, db_path: Path | str = DEFAULT_DB_PATH) -> None:
        self.db_path = ensure_database(db_path)
        self._db = get_database(db_path=self.db_path)
        self._ip_classifier = IpClassifier()
        # El repositorio comparte el punto único de conexión (_connection) y
        # pide los metadatos de enriquecimiento al store en el momento de
        # crear un perfil nuevo; ambas indirecciones se resuelven en tiempo
        # de llamada para que los parches de tests sigan aplicando.
        self._repository = OffenseRepository(
            self.db_path,
            connection_factory=lambda: self._connection(),
            metadata_provider=lambda ip: self._enrich_ip(ip),
        )
        # Caché TTL para las entradas de whitelist que son dominios; su IP
        # puede ser dinámica, así que la resolución caduca a los 5 minutos.
        self._dns_cache = DnsWhitelistCache()

    def _connection(self):
        return self._db.connect()

    def _parse_iso_datetime(self, value: object | None) -> Optional[datetime]:
        return parse_iso_datetime(value)

    def _serialize_tags(self, value: object | None) -> Optional[str]:
        if value is None:
            return None
        if isinstance(value, str):
            return value
        try:
            return json.dumps(value)
        except (TypeError, ValueError):
            return None

    def _normalize_offense_fields(
        self,
        *,
        context: Optional[Dict[str, object]],
        plugin: Optional[str],
        event_id: Optional[str],
        event_type: Optional[str],
        method: Optional[str],
        status_code: Optional[str | int],
        protocol: Optional[str],
        src_port: Optional[int],
        dst_ip: Optional[str],
        dst_port: Optional[int],
        firewall_id: Optional[str],
        rule_id: Optional[str],
        tags: Optional[object],
    ) -> Dict[str, object]:
        context = context or {}
        plugin = plugin or context.get("plugin")
        event_id = event_id or context.get("event_id") or context.get("eventId")
        event_type = event_type or context.get("event_type") or context.get("alert_type")
        method = method or context.get("method")
        status_value = status_code if status_code is not None else context.get("status_code")
        if status_value is not None:
            status_value = str(status_value)
        protocol = protocol or context.get("protocol")
        src_port = src_port if src_port is not None else context.get("src_port")
        dst_ip = dst_ip or context.get("dst_ip")
        dst_port = dst_port if dst_port is not None else context.get("dst_port")
        if dst_port is None:
            dst_port = context.get("port")
        firewall_id = firewall_id or context.get("firewall_id")
        rule_id = rule_id or context.get("rule_id")
        tags = tags if tags is not None else context.get("tags") or context.get("alert_tags")

        return {
            "plugin": plugin,
            "event_id": event_id,
            "event_type": event_type,
            "method": method,
            "status_code": status_value,
            "protocol": protocol,
            "src_port": src_port,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "firewall_id": firewall_id,
            "rule_id": rule_id,
            "tags": self._serialize_tags(tags),
        }

    def record(
        self,
        *,
        source_ip: str,
        description: str,
        severity: str = "medio",
        host: Optional[str] = None,
        path: Optional[str] = None,
        user_agent: Optional[str] = None,
        context: Optional[Dict[str, object]] = None,
        plugin: Optional[str] = None,
        event_id: Optional[str] = None,
        event_type: Optional[str] = None,
        method: Optional[str] = None,
        status_code: Optional[str | int] = None,
        protocol: Optional[str] = None,
        src_port: Optional[int] = None,
        dst_ip: Optional[str] = None,
        dst_port: Optional[int] = None,
        firewall_id: Optional[str] = None,
        rule_id: Optional[str] = None,
        tags: Optional[object] = None,
        ingested_at: Optional[datetime] = None,
    ) -> OffenseRecord:
        """Inserta una ofensa y devuelve la fila creada."""

        created_at = datetime.now(timezone.utc)
        ingested_at = ingested_at or created_at
        if ingested_at.tzinfo is None:
            ingested_at = ingested_at.replace(tzinfo=timezone.utc)
        fields = self._normalize_offense_fields(
            context=context,
            plugin=plugin,
            event_id=event_id,
            event_type=event_type,
            method=method,
            status_code=status_code,
            protocol=protocol,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            firewall_id=firewall_id,
            rule_id=rule_id,
            tags=tags,
        )
        context_json = json.dumps(context) if context else None
        offense_id = self._repository.insert_offense(
            source_ip=source_ip,
            description=description,
            severity=severity,
            host=host,
            path=path,
            user_agent=user_agent,
            context_json=context_json,
            fields=fields,
            ingested_at=ingested_at,
            created_at=created_at,
        )

        return OffenseRecord(
            id=offense_id,
            source_ip=source_ip,
            description=description,
            severity=severity,
            host=host,
            path=path,
            user_agent=user_agent,
            context=context,
            plugin=fields.get("plugin"),
            event_id=fields.get("event_id"),
            event_type=fields.get("event_type"),
            method=fields.get("method"),
            status_code=fields.get("status_code"),
            protocol=fields.get("protocol"),
            src_port=fields.get("src_port"),
            dst_ip=fields.get("dst_ip"),
            dst_port=fields.get("dst_port"),
            firewall_id=fields.get("firewall_id"),
            rule_id=fields.get("rule_id"),
            tags=fields.get("tags"),
            ingested_at=ingested_at,
            created_at=created_at,
            created_at_epoch=int(created_at.timestamp()),
        )

    def record_many(self, offenses: Iterable[Dict[str, object]]) -> None:
        """Inserta en bloque varias ofensas en una sola transacción."""

        prepared: List[tuple] = []
        for offense in offenses:
            created_at_raw = offense.get("created_at")
            parsed_created = self._parse_iso_datetime(created_at_raw)
            created_at = parsed_created or datetime.now(timezone.utc)
            if created_at.tzinfo is None:
                created_at = created_at.replace(tzinfo=timezone.utc)
            ingested_at_raw = offense.get("ingested_at")
            ingested_at = (
                self._parse_iso_datetime(ingested_at_raw) or datetime.now(timezone.utc)
            )
            if ingested_at.tzinfo is None:
                ingested_at = ingested_at.replace(tzinfo=timezone.utc)
            context = offense.get("context") or {}
            fields = self._normalize_offense_fields(
                context=context if isinstance(context, dict) else {},
                plugin=offense.get("plugin"),
                event_id=offense.get("event_id"),
                event_type=offense.get("event_type"),
                method=offense.get("method"),
                status_code=offense.get("status_code"),
                protocol=offense.get("protocol"),
                src_port=offense.get("src_port"),
                dst_ip=offense.get("dst_ip"),
                dst_port=offense.get("dst_port"),
                firewall_id=offense.get("firewall_id"),
                rule_id=offense.get("rule_id"),
                tags=offense.get("tags"),
            )
            source_ip = offense.get("source_ip", "desconocido")
            row = (
                source_ip,
                offense.get("description", "Actividad sospechosa"),
                offense.get("severity", "medio"),
                offense.get("host"),
                offense.get("path"),
                offense.get("user_agent"),
                json.dumps(context) if context else None,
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
            )
            prepared.append((row, source_ip, created_at))

        self._repository.insert_many(prepared)

    def list_recent(self, limit: int = 50) -> List[OffenseRecord]:
        """Recupera las últimas ofensas registradas."""

        return self._repository.list_recent(limit)

    def latest(self) -> Optional[OffenseRecord]:
        """Devuelve la última ofensa registrada."""

        return self._repository.latest()

    def list_recent_by_description_prefix(
        self, prefix: str, limit: int = 50
    ) -> List[OffenseRecord]:
        """Recupera ofensas recientes filtradas por prefijo de descripción."""

        return self._repository.list_recent_by_description_prefix(prefix, limit)

    def count_by_description_prefix_since(self, prefix: str, since: datetime) -> int:
        """Cuenta ofensas con prefijo en la descripción desde una fecha."""

        return self._repository.count_by_description_prefix_since(prefix, since)

    def last_seen_by_description_prefix(self, prefix: str) -> Optional[datetime]:
        """Devuelve la fecha más reciente para un prefijo de descripción."""

        return self._repository.last_seen_by_description_prefix(prefix)

    def list_by_ip(self, ip: str, limit: int = 50) -> List[OffenseRecord]:
        """Devuelve ofensas asociadas a una IP concreta."""

        return self._repository.list_by_ip(ip, limit)

    def count_all(self) -> int:
        """Devuelve el número total de ofensas almacenadas."""

        return self._repository.count_all()

    def count_since_id(self, last_id: int) -> int:
        """Cuenta ofensas con id mayor al especificado."""

        if last_id <= 0:
            return self.count_all()
        return self._repository.count_since_id(last_id)

    def counts_by_plugin_since_id(self, last_id: int = 0) -> tuple[Dict[str, int], int]:
        """Cuenta ofensas por plugin con id mayor al dado.

        Devuelve ``(recuentos, id máximo visto)``. Ver
        ``OffenseRepository.counts_by_plugin_since_id`` para los detalles del
        plan de consulta (agregación con índice solo en la primera pasada,
        luego lectura incremental por clave primaria).
        """

        return self._repository.counts_by_plugin_since_id(last_id)

    def database_size_bytes(self) -> Optional[int]:
        """Tamaño del fichero SQLite en bytes; None con otros backends."""

        return self._repository.database_size_bytes()

    def count_by_ip(self, ip: str) -> int:
        """Cuenta ofensas totales asociadas a una IP."""

        return self._repository.count_by_ip(ip)

    def count_since(self, since: datetime) -> int:
        """Cuenta ofensas registradas desde un momento concreto."""

        return self._repository.count_since(since)

    def count_by_ip_since(self, ip: str, since: datetime) -> int:
        """Cuenta ofensas de una IP desde un momento concreto."""

        return self._repository.count_by_ip_since(ip, since)

    def purge_old_offenses(
        self,
        *,
        retention_days: int,
        exempt_min_blocks: int = 4,
        batch_size: int = 10_000,
    ) -> int:
        """Borra por lotes las ofensas más antiguas que la retención.

        Ver ``OffenseRepository.purge_old_offenses``: las IPs con
        ``exempt_min_blocks`` o más bloqueos quedan exentas y cada lote va
        en su propia transacción. Devuelve el total de filas borradas.
        """

        return self._repository.purge_old_offenses(
            retention_days=retention_days,
            exempt_min_blocks=exempt_min_blocks,
            batch_size=batch_size,
        )

    def offense_counts_by_ip(self, since: Optional[datetime] = None) -> Dict[str, int]:
        """Devuelve recuentos de ofensas agregados por IP."""

        return self._repository.offense_counts_by_ip(since)

    def offense_counts_by_ip_freshness(self, since: datetime) -> Dict[str, int]:
        """Devuelve recuentos de ofensas por IPs nuevas vs conocidas."""

        return self._repository.offense_counts_by_ip_freshness(since)

    def timeline(self, window: timedelta, *, bucket: str = "hour") -> List[Dict[str, str | int]]:
        """Devuelve recuentos agregados por intervalo para un periodo."""

        return self._repository.timeline(window, bucket=bucket)

    def count_by_ip_type(self) -> Dict[str, int]:
        """Devuelve recuentos de IPs agregados por tipo."""

        return self._repository.count_by_ip_type()

    def refresh_cloud_ranges(self) -> Dict[str, int]:
        """Actualiza los rangos de cloud providers."""
        return self._ip_classifier.refresh_cloud_ranges()

    def get_cloud_stats(self) -> Dict[str, int]:
        """Devuelve estadísticas de los rangos de cloud cargados."""
        return self._ip_classifier.get_cloud_stats()

    def get_reaction_time_stats(
        self, window: Optional[str] = None
    ) -> Dict[str, object]:
        """Calcula estadísticas de tiempo de reacción entre ofensa y bloqueo.

        Args:
            window: Ventana temporal: '24h', '7d' o None para todo el historial.

        Returns:
            Diccionario con estadísticas: min, max, avg, median, p90, p99,
            total de bloqueos analizados, y distribución por rangos.
        """
        # Calcular cutoff según ventana
        cutoff = None
        if window == "24h":
            cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
        elif window == "7d":
            cutoff = datetime.now(timezone.utc) - timedelta(days=7)

        rows = self._repository.reaction_time_rows(cutoff)

        reaction_times: List[float] = []
        for row in rows:
            block_created = row[2]
            offense_created = row[3]
            if not offense_created or not block_created:
                continue
            try:
                offense_dt = datetime.fromisoformat(
                    offense_created.replace("Z", "+00:00")
                )
                block_dt = datetime.fromisoformat(
                    block_created.replace("Z", "+00:00")
                )
                # Normalizar ambos a UTC naive para comparación
                if offense_dt.tzinfo is not None:
                    offense_dt = offense_dt.replace(tzinfo=None)
                if block_dt.tzinfo is not None:
                    block_dt = block_dt.replace(tzinfo=None)
                diff_seconds = (block_dt - offense_dt).total_seconds()
                if diff_seconds >= 0:
                    reaction_times.append(diff_seconds)
            except (ValueError, AttributeError, TypeError):
                continue

        if not reaction_times:
            return {
                "total_blocks": 0,
                "blocks_with_offense": 0,
                "min_seconds": None,
                "max_seconds": None,
                "avg_seconds": None,
                "median_seconds": None,
                "p90_seconds": None,
                "p99_seconds": None,
                "distribution": {},
            }

        reaction_times.sort()
        total = len(reaction_times)

        # Distribución por rangos
        distribution = {
            "sub_1s": len([t for t in reaction_times if t < 1]),
            "1s_to_5s": len([t for t in reaction_times if 1 <= t < 5]),
            "5s_to_10s": len([t for t in reaction_times if 5 <= t < 10]),
            "over_10s": len([t for t in reaction_times if t >= 10]),
        }

        return {
            "total_blocks": len(rows),
            "blocks_with_offense": total,
            "min_seconds": round(min(reaction_times), 3),
            "max_seconds": round(max(reaction_times), 3),
            "avg_seconds": round(sum(reaction_times) / total, 3),
            "median_seconds": round(reaction_times[total // 2], 3),
            "p90_seconds": round(reaction_times[int(total * 0.9)], 3),
            "p99_seconds": round(reaction_times[int(total * 0.99)], 3),
            "distribution": distribution,
        }

    def list_ip_profiles(self, limit: int = 100) -> List[IpProfile]:
        """Devuelve la lista de IPs conocidas con contadores básicos."""

        return self._repository.list_ip_profiles(limit)

    def search_ip_profiles(self, query: str, limit: int = 100) -> List[IpProfile]:
        """Busca perfiles IP por IP, DNS inverso, geo o metadatos básicos."""

        needle = (query or "").strip().lower()
        if not needle:
            return self.list_ip_profiles(limit)

        return self._repository.search_ip_profiles(needle, limit)

    def count_ip_profiles(self) -> int:
        """Devuelve el total de IPs registradas en el perfil."""

        return self._repository.count_ip_profiles()

    def offense_window_by_ip(self, ip: str) -> tuple[Optional[datetime], Optional[datetime]]:
        """Devuelve la primera y última ofensa registradas para una IP."""

        return self._repository.offense_window_by_ip(ip)

    def get_ip_profile(self, ip: str) -> Optional[IpProfile]:
        """Recupera los metadatos de una IP concreta."""

        return self._repository.get_ip_profile(ip)

    def get_ip_profiles_by_ips(self, ips: Iterable[str]) -> Dict[str, IpProfile]:
        return self._repository.get_ip_profiles_by_ips(ips)

    def offense_counts_total_by_ip(self) -> Dict[str, int]:
        return self._repository.offense_counts_total_by_ip()

    def block_counts_total_by_ip(self) -> Dict[str, int]:
        return self._repository.block_counts_total_by_ip()

    def refresh_ip_profile(self, ip: str) -> Optional[IpProfile]:
        """Recalcula los datos enriquecidos de una IP."""

        metadata = self._enrich_ip(ip)
        now = datetime.now(timezone.utc)
        self._repository.upsert_ip_profile(ip, metadata, now=now)
        return self.get_ip_profile(ip)

    def add_whitelist(self, cidr: str, note: Optional[str] = None) -> WhitelistEntry:
        """Inserta una entrada en la lista blanca local."""

        created_at = datetime.now(timezone.utc)
        entry_id = self._repository.add_whitelist(cidr, note, created_at=created_at)
        self._dns_cache.invalidate()
        return WhitelistEntry(id=entry_id, cidr=cidr, note=note, created_at=created_at)

    def list_whitelist(self) -> List[WhitelistEntry]:
        """Devuelve todas las entradas de whitelist."""

        return self._repository.list_whitelist()

    def delete_whitelist(self, entry_id: int) -> None:
        self._repository.delete_whitelist(entry_id)
        self._dns_cache.invalidate()

    def is_whitelisted(self, ip: str) -> bool:
        """Comprueba si una IP pertenece a alguna entrada de whitelist.

        Las entradas que no son IP/CIDR se tratan como dominios y se
        comparan contra las direcciones a las que resuelven (con caché TTL,
        ver :class:`DnsWhitelistCache`).
        """

        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return False

        for entry in self.list_whitelist():
            value = (entry.cidr or "").strip()
            if not value:
                continue
            try:
                network = ipaddress.ip_network(value, strict=False)
            except ValueError:
                # Entrada de dominio: coincide si la IP es una de las
                # direcciones a las que resuelve.
                if address in self._dns_cache.addresses_for(value):
                    return True
                continue
            if address in network:
                return True
        return False

    def _ensure_ip_profile(self, ip: str, *, seen_at: Optional[datetime] = None) -> None:
        """Garantiza que existe una entrada de IP y actualiza last_seen."""

        seen = seen_at or datetime.now(timezone.utc)
        self._repository.touch_ip_profile(ip, seen_at=seen, increment_offenses=0)

    def _enrich_ip(self, ip: str) -> Dict[str, object]:
        """Obtiene información enriquecida de la IP incluyendo clasificación.

        Reverse DNS se obtiene con la librería estándar. La geolocalización
        y datos de clasificación se consultan desde ip-api.com si se habilita
        con ``MIMOSA_GEOIP_ENABLED=true``.
        """

        reverse_dns: Optional[str] = None
        try:
            reverse_dns = socket.gethostbyaddr(ip)[0]
        except (socket.gaierror, socket.herror, OSError):  # Errores de resolución DNS
            reverse_dns = None

        geo, api_data = self._lookup_geo(ip)
        country_code = None
        enriched_source = None
        if geo:
            try:
                payload = json.loads(geo)
                if isinstance(payload, dict):
                    country_code = payload.get("country_code") or payload.get("countryCode")
                    enriched_source = payload.get("provider")
            except json.JSONDecodeError:
                country_code = None
                enriched_source = None

        # Clasificar la IP usando el clasificador
        classification = self._ip_classifier.classify(
            ip=ip,
            rdns=reverse_dns,
            api_data=api_data,
        )

        return {
            "geo": geo,
            "whois": None,
            "reverse_dns": reverse_dns,
            "ip_type": classification.ip_type.value,
            "ip_type_confidence": classification.confidence,
            "ip_type_source": classification.source,
            "ip_type_provider": classification.provider,
            "isp": classification.isp,
            "org": classification.org,
            "asn": classification.asn,
            "is_proxy": classification.is_proxy,
            "is_mobile": classification.is_mobile,
            "is_hosting": classification.is_hosting,
            "country_code": country_code,
            "risk_score": None,
            "labels": None,
            "enriched_source": enriched_source,
        }

    def _lookup_geo(self, ip: str) -> tuple[Optional[str], Optional[Dict[str, object]]]:
        """Obtiene geolocalización y datos de clasificación de ip-api.com.

        Returns:
            Tupla (geo_json, api_data) donde:
            - geo_json: JSON string con lat, lon, country, etc.
            - api_data: Dict con hosting, proxy, mobile, isp, org, as
        """
        try:
            ip_obj = ipaddress.ip_address(ip)
        except ValueError:
            return None, None
        if not ip_obj.is_global:
            return None, None
        enabled = os.getenv("MIMOSA_GEOIP_ENABLED", "false").lower() == "true"
        if not enabled:
            return None, None
        provider = os.getenv("MIMOSA_GEOIP_PROVIDER", "ip-api").lower()
        if provider != "ip-api":
            return None, None
        base_url = os.getenv("MIMOSA_GEOIP_ENDPOINT", "http://ip-api.com/json")
        # Campos extendidos para clasificación de IP
        fields = "status,message,lat,lon,country,countryCode,regionName,city,timezone,isp,org,as,asname,hosting,proxy,mobile"
        url = f"{base_url.rstrip('/')}/{ip}"
        data = self._fetch_geo_payload(url, fields)
        if not data and base_url.startswith("https://ip-api.com"):
            parsed = urlparse(url)
            fallback = parsed._replace(scheme="http")
            data = self._fetch_geo_payload(urlunparse(fallback), fields)
        if not data:
            return None, None
        geo_payload = {
            "lat": data.get("lat"),
            "lon": data.get("lon"),
            "city": data.get("city"),
            "region": data.get("regionName"),
            "country": data.get("country"),
            "country_code": data.get("countryCode"),
            "timezone": data.get("timezone"),
            "provider": "ip-api",
        }
        geo_json = None
        if geo_payload.get("lat") is not None and geo_payload.get("lon") is not None:
            geo_json = json.dumps(geo_payload)
        # Datos adicionales para clasificación
        api_data = {
            "isp": data.get("isp"),
            "org": data.get("org"),
            "as": data.get("as"),
            "asname": data.get("asname"),
            "hosting": data.get("hosting", False),
            "proxy": data.get("proxy", False),
            "mobile": data.get("mobile", False),
        }
        return geo_json, api_data

    def _fetch_geo_payload(self, url: str, fields: str) -> Optional[Dict[str, object]]:
        try:
            response = httpx.get(
                url,
                params={"fields": fields},
                timeout=3.0,
            )
            data = response.json()
        except httpx.HTTPError:
            return None
        except json.JSONDecodeError:
            return None
        if data.get("status") != "success":
            return None
        return data

    def reset(self) -> None:
        """Limpia ofensas y perfiles almacenados.

        Si la base de datos estuviera corrupta, se elimina el fichero y se
        vuelve a crear con el esquema esperado.
        """

        db_path = Path(self.db_path)
        try:
            self._repository.delete_offenses_and_profiles()
        except DatabaseError as exc:
            if self._repository.backend == "sqlite" and _should_rebuild_sqlite(exc):
                db_path.unlink(missing_ok=True)
                ensure_database(db_path)
                return
            raise
        ensure_database(db_path)
