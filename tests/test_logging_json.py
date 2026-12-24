"""Tarea observabilidad#3: logs estructurados opt-in con id de petición.

Con ``MIMOSA_LOG_JSON=1`` cada línea de log es JSON válido con timestamp,
nivel, logger, mensaje, id de petición y excepción si la hay; sin la variable
no se toca la configuración. Cada respuesta HTTP devuelve el id en la
cabecera ``X-Request-ID``.
"""
from __future__ import annotations

import io
import json
import logging
from pathlib import Path
from typing import Iterator
from unittest.mock import patch

import pytest
from fastapi import FastAPI
from starlette.testclient import TestClient

import conftest  # noqa: F401 - añade la raíz del repo al sys.path

from mimosa.core.blocking import BlockManager
from mimosa.core.offenses import OffenseStore
from mimosa.web.auth import UserStore
from mimosa.web.logging_setup import (
    JsonFormatter,
    RequestIdFilter,
    RequestIdMiddleware,
    json_logging_enabled,
    setup_logging,
)

_UVICORN_LOGGERS = ("uvicorn", "uvicorn.error", "uvicorn.access")


@pytest.fixture(autouse=True)
def _restaurar_logging() -> Iterator[None]:
    """Deja el logging global como estaba: setup_logging() toca el root."""

    root = logging.getLogger()
    saved_root = (list(root.handlers), root.level)
    saved_uvicorn = {
        name: (list(logging.getLogger(name).handlers), logging.getLogger(name).propagate)
        for name in _UVICORN_LOGGERS
    }
    try:
        yield
    finally:
        root.handlers, root.level = saved_root[0], saved_root[1]
        for name, (handlers, propagate) in saved_uvicorn.items():
            logging.getLogger(name).handlers = handlers
            logging.getLogger(name).propagate = propagate


def _leer_lineas_json(buffer: io.StringIO) -> list[dict]:
    lineas = [line for line in buffer.getvalue().splitlines() if line]
    return [json.loads(line) for line in lineas]


def test_sin_variable_no_se_toca_el_logging(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MIMOSA_LOG_JSON", raising=False)
    root = logging.getLogger()
    antes = list(root.handlers)

    assert json_logging_enabled() is False
    assert setup_logging() is False
    assert root.handlers == antes


def test_con_variable_configura_root_y_alinea_uvicorn(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MIMOSA_LOG_JSON", "1")

    assert setup_logging() is True
    # Idempotente: una segunda llamada no acumula handlers.
    assert setup_logging() is True

    root = logging.getLogger()
    assert len(root.handlers) == 1
    assert isinstance(root.handlers[0].formatter, JsonFormatter)
    for name in _UVICORN_LOGGERS:
        uvicorn_logger = logging.getLogger(name)
        assert uvicorn_logger.handlers == []
        assert uvicorn_logger.propagate is True


def test_cada_linea_es_json_con_los_campos_pedidos(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MIMOSA_LOG_JSON", "true")
    setup_logging()
    handler = logging.getLogger().handlers[0]
    buffer = io.StringIO()
    handler.setStream(buffer)

    logger = logging.getLogger("mimosa.test.json")
    logger.info("mensaje normal con acentos: aquí")
    try:
        raise ValueError("algo roto")
    except ValueError:
        logger.exception("fallo capturado")

    lineas = _leer_lineas_json(buffer)
    assert len(lineas) == 2

    normal, con_excepcion = lineas
    for linea in lineas:
        assert linea["logger"] == "mimosa.test.json"
        # Timestamp ISO 8601 en UTC.
        assert "T" in linea["timestamp"] and linea["timestamp"].endswith("+00:00")
    assert normal["level"] == "INFO"
    assert normal["message"] == "mensaje normal con acentos: aquí"
    assert "exception" not in normal
    assert con_excepcion["level"] == "ERROR"
    assert "ValueError: algo roto" in con_excepcion["exception"]


def _app_minima_con_middleware() -> FastAPI:
    app = FastAPI()

    @app.get("/ping")
    def ping() -> dict:
        logging.getLogger("mimosa.test.peticion").info("dentro de la petición")
        return {"ok": True}

    app.add_middleware(RequestIdMiddleware)
    return app


def test_los_logs_de_una_peticion_llevan_su_request_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MIMOSA_LOG_JSON", "1")
    setup_logging()
    handler = logging.getLogger().handlers[0]
    buffer = io.StringIO()
    handler.setStream(buffer)

    client = TestClient(_app_minima_con_middleware())
    respuesta = client.get("/ping")

    assert respuesta.status_code == 200
    request_id = respuesta.headers["X-Request-ID"]
    assert request_id

    lineas = _leer_lineas_json(buffer)
    del_endpoint = [l for l in lineas if l["logger"] == "mimosa.test.peticion"]
    assert len(del_endpoint) == 1
    assert del_endpoint[0]["request_id"] == request_id

    # Un log fuera de una petición no lleva request_id.
    buffer.truncate(0)
    buffer.seek(0)
    logging.getLogger("mimosa.test.fuera").info("fuera de petición")
    (fuera,) = _leer_lineas_json(buffer)
    assert "request_id" not in fuera


def test_request_id_entrante_se_reutiliza_si_es_seguro() -> None:
    client = TestClient(_app_minima_con_middleware())

    con_id = client.get("/ping", headers={"X-Request-ID": "proxy-abc.123"})
    assert con_id.headers["X-Request-ID"] == "proxy-abc.123"

    # Uno con caracteres peligrosos se descarta y se genera otro.
    malicioso = client.get("/ping", headers={"X-Request-ID": "inyectado\tcon blancos"})
    assert malicioso.headers["X-Request-ID"] != "inyectado\tcon blancos"
    assert len(malicioso.headers["X-Request-ID"]) == 32  # uuid4().hex


@pytest.fixture()
def app_real(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("MIMOSA_DISABLE_PLUGINS", "true")
    monkeypatch.delenv("MIMOSA_UNBLOCK_PORT", raising=False)
    db_path = tmp_path / "mimosa.db"
    offense_store = OffenseStore(db_path=db_path)
    user_store = UserStore(path=tmp_path / "users.json")

    from mimosa.web.app import create_app

    with patch("mimosa.web.app.UserStore", lambda: user_store):
        return create_app(
            offense_store=offense_store,
            block_manager=BlockManager(db_path=db_path),
            proxytrap_stats_path=tmp_path / "proxytrap.json",
            portdetector_stats_path=tmp_path / "portdetector.json",
        )


def test_la_app_real_devuelve_x_request_id(app_real) -> None:
    with TestClient(app_real) as client:
        respuesta = client.get("/healthz")
    assert respuesta.status_code in (200, 503)
    assert len(respuesta.headers["X-Request-ID"]) == 32
