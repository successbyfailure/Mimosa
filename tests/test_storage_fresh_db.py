"""La creación de una base de datos nueva no debe fallar.

Regresión: la migración de `blocks_count_month` hacía un UPDATE que
referenciaba la tabla `blocks` antes de crearla, así que `ensure_database`
reventaba en bases de datos nuevas (sqlite3.OperationalError: no such table).
"""
from pathlib import Path

import conftest  # noqa: F401 - añade la raíz del repo al sys.path

from mimosa.core.storage import ensure_database


def test_ensure_database_sobre_bd_nueva(tmp_path: Path) -> None:
    db_path = tmp_path / "nueva.db"
    assert ensure_database(db_path) == db_path
    # Idempotente: una segunda pasada tampoco falla.
    assert ensure_database(db_path) == db_path
