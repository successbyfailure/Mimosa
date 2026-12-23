import socket
import time
from tempfile import TemporaryDirectory

import pytest

from mimosa.core.blocking import BlockManager
from mimosa.core.offenses import OffenseStore
from mimosa.core.plugins import PortDetectorConfig, PortDetectorRule
from mimosa.core.portdetector import PortBindingError, PortDetectorService
from mimosa.core.rules import OffenseRuleStore
from tests.helpers import MemoryFirewall


def _free_port() -> int:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]
    except PermissionError:
        pytest.skip("Socket operations not permitted in this environment")


def test_portdetector_records_tcp_offense() -> None:
    with TemporaryDirectory() as tmp:
        offense_store = OffenseStore(db_path=f"{tmp}/mimosa.db")
        block_manager = BlockManager(db_path=offense_store.db_path)
        rule_store = OffenseRuleStore(db_path=offense_store.db_path)
        service = PortDetectorService(
            offense_store,
            block_manager,
            rule_store,
            gateway_factory=lambda: MemoryFirewall(),
        )

        port = _free_port()
        config = PortDetectorConfig(
            enabled=True,
            default_severity="alto",
            rules=[PortDetectorRule(protocol="tcp", port=port, severity="alto")],
        )
        try:
            service.apply_config(config)
        except PortBindingError as exc:
            pytest.skip(f"Cannot bind TCP sockets: {exc}")

        with socket.create_connection(("127.0.0.1", port), timeout=2):
            pass
        time.sleep(0.2)

        offenses = offense_store.list_recent(5)
        assert any(off.description == f"portdetector TCP:{port}" for off in offenses)
        service.stop()


def test_portdetector_records_udp_offense() -> None:
    # El bloqueo por UDP es opcional (udp_blocking); aquí se prueba el camino
    # con la opción activada. El comportamiento por defecto (sin ofensa) se
    # prueba en test_udp_hit_por_defecto_no_genera_ofensa.
    with TemporaryDirectory() as tmp:
        offense_store = OffenseStore(db_path=f"{tmp}/mimosa.db")
        block_manager = BlockManager(db_path=offense_store.db_path)
        rule_store = OffenseRuleStore(db_path=offense_store.db_path)
        service = PortDetectorService(
            offense_store,
            block_manager,
            rule_store,
            gateway_factory=lambda: MemoryFirewall(),
        )

        port = _free_port()
        config = PortDetectorConfig(
            enabled=True,
            default_severity="medio",
            rules=[PortDetectorRule(protocol="udp", port=port, severity="bajo")],
            udp_blocking=True,
        )
        try:
            service.apply_config(config)
        except PortBindingError as exc:
            pytest.skip(f"Cannot bind UDP sockets: {exc}")

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.sendto(b"ping", ("127.0.0.1", port))
        time.sleep(0.2)

        offenses = offense_store.list_recent(5)
        assert any(off.description == f"portdetector UDP:{port}" for off in offenses)
        service.stop()


def _build_service(tmp: str) -> tuple[OffenseStore, BlockManager, PortDetectorService]:
    offense_store = OffenseStore(db_path=f"{tmp}/mimosa.db")
    block_manager = BlockManager(db_path=offense_store.db_path)
    rule_store = OffenseRuleStore(db_path=offense_store.db_path)
    service = PortDetectorService(
        offense_store,
        block_manager,
        rule_store,
        gateway_factory=lambda: MemoryFirewall(),
    )
    return offense_store, block_manager, service


def test_udp_hit_por_defecto_no_genera_ofensa() -> None:
    """Hallazgo 2 (dic-2026): un datagrama UDP con origen falsificado no debe
    poder provocar bloqueos. Por defecto los hits UDP solo cuentan estadística."""
    with TemporaryDirectory() as tmp:
        offense_store, block_manager, service = _build_service(tmp)
        service.config = PortDetectorConfig(
            enabled=True,
            rules=[PortDetectorRule(protocol="udp", port=53, severity="alto")],
        )

        service._register_hit("203.0.113.5", 53, "udp", "alto")

        assert offense_store.list_recent(5) == []
        assert block_manager.list() == []
        assert service._port_hits.get("udp:53") == 1


def test_udp_hit_con_udp_blocking_genera_ofensa() -> None:
    with TemporaryDirectory() as tmp:
        offense_store, _, service = _build_service(tmp)
        service.config = PortDetectorConfig(
            enabled=True,
            rules=[PortDetectorRule(protocol="udp", port=53, severity="alto")],
            udp_blocking=True,
        )

        service._register_hit("203.0.113.5", 53, "udp", "alto")

        offenses = offense_store.list_recent(5)
        assert any(off.description == "portdetector UDP:53" for off in offenses)
        assert service._port_hits.get("udp:53") == 1


def test_tcp_hit_sigue_generando_ofensa_sin_udp_blocking() -> None:
    with TemporaryDirectory() as tmp:
        offense_store, _, service = _build_service(tmp)
        service.config = PortDetectorConfig(
            enabled=True,
            rules=[PortDetectorRule(protocol="tcp", port=2222, severity="alto")],
        )

        service._register_hit("203.0.113.5", 2222, "tcp", "alto")

        offenses = offense_store.list_recent(5)
        assert any(off.description == "portdetector TCP:2222" for off in offenses)


def test_apply_config_conserva_udp_blocking() -> None:
    with TemporaryDirectory() as tmp:
        _, _, service = _build_service(tmp)
        service.apply_config(
            PortDetectorConfig(enabled=False, rules=[], udp_blocking=True)
        )
        assert service.config.udp_blocking is True


class _FailingFirewall(MemoryFirewall):
    def block_ip(self, ip: str, reason: str, duration_minutes: int | None = None) -> None:  # noqa: ARG002
        raise TimeoutError("firewall timeout")


def test_portdetector_thread_survives_firewall_errors() -> None:
    with TemporaryDirectory() as tmp:
        offense_store = OffenseStore(db_path=f"{tmp}/mimosa.db")
        block_manager = BlockManager(db_path=offense_store.db_path)
        rule_store = OffenseRuleStore(db_path=offense_store.db_path)
        service = PortDetectorService(
            offense_store,
            block_manager,
            rule_store,
            gateway_factory=lambda: _FailingFirewall(),
        )

        port = _free_port()
        config = PortDetectorConfig(
            enabled=True,
            default_severity="alto",
            rules=[PortDetectorRule(protocol="tcp", port=port, severity="alto")],
        )
        try:
            service.apply_config(config)
        except PortBindingError as exc:
            pytest.skip(f"Cannot bind TCP sockets: {exc}")

        for _ in range(2):
            with socket.create_connection(("127.0.0.1", port), timeout=2):
                pass
            time.sleep(0.1)

        offenses = offense_store.list_recent(10)
        hits = [off for off in offenses if off.description == f"portdetector TCP:{port}"]
        assert len(hits) >= 2
        service.stop()
