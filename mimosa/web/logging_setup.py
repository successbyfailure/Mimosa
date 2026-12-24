"""Logging estructurado opt-in y propagación del id de petición.

Con ``MIMOSA_LOG_JSON=1`` cada línea de log sale como un objeto JSON con
timestamp, nivel, logger, mensaje, id de petición (si la emite una petición
HTTP) y excepción (si la hay). Sin la variable no se toca nada: sigue
mandando el formato de uvicorn, como hasta ahora.

El id de petición viaja en un ``ContextVar`` que fija ``RequestIdMiddleware``
y que un ``logging.Filter`` copia a cada registro, así que acompaña también a
los access logs de uvicorn (se emiten dentro del contexto de la petición).
"""
from __future__ import annotations

import json
import logging
import os
import re
import uuid
from contextvars import ContextVar
from datetime import datetime, timezone

from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

REQUEST_ID_HEADER = "X-Request-ID"

# Un proxy delante puede traer ya su propio id; se acepta solo si es inocuo
# (sin espacios, saltos de línea ni caracteres de control) para no dejar que
# un cliente inyecte contenido arbitrario en los logs o en la cabecera.
_SAFE_REQUEST_ID = re.compile(r"^[A-Za-z0-9._-]{1,128}$")

request_id_var: ContextVar[str | None] = ContextVar("mimosa_request_id", default=None)

# Loggers de uvicorn que, en modo JSON, pasan a propagar al root para que
# compartan formateador (incluye los access logs).
_UVICORN_LOGGERS = ("uvicorn", "uvicorn.error", "uvicorn.access")


def json_logging_enabled() -> bool:
    """Indica si el opt-in de logs JSON está activo en el entorno."""

    return os.environ.get("MIMOSA_LOG_JSON", "").strip().lower() in {"1", "true", "yes", "on"}


class RequestIdFilter(logging.Filter):
    """Copia el id de petición del contexto a cada registro de log."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.request_id = request_id_var.get()
        return True


class JsonFormatter(logging.Formatter):
    """Formatea cada registro como una línea JSON autocontenida."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(
                timespec="milliseconds"
            ),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        request_id = getattr(record, "request_id", None) or request_id_var.get()
        if request_id:
            payload["request_id"] = request_id
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        elif record.exc_text:
            payload["exception"] = record.exc_text
        if record.stack_info:
            payload["stack"] = self.formatStack(record.stack_info)
        return json.dumps(payload, ensure_ascii=False, default=str)


def setup_logging() -> bool:
    """Configura el logging JSON si ``MIMOSA_LOG_JSON`` lo pide.

    Devuelve ``True`` si lo configuró. Sin la variable no hace nada, para que
    en desarrollo se siga leyendo el texto plano de uvicorn. Es idempotente:
    reemplaza los handlers del root en vez de acumularlos, así que puede
    llamarse en cada import o en tests sin duplicar líneas.

    Debe llamarse al importar la app: uvicorn configura sus loggers en
    ``Config.__init__``, antes de importar la app, así que lo que se haga
    aquí prevalece.
    """

    if not json_logging_enabled():
        return False

    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    handler.addFilter(RequestIdFilter())

    root = logging.getLogger()
    root.handlers = [handler]
    if root.level > logging.INFO or root.level == logging.NOTSET:
        root.setLevel(logging.INFO)

    # Los access logs y errores de uvicorn pasan por el mismo handler JSON.
    for name in _UVICORN_LOGGERS:
        uvicorn_logger = logging.getLogger(name)
        uvicorn_logger.handlers = []
        uvicorn_logger.propagate = True

    return True


class RequestIdMiddleware:
    """Middleware ASGI que asigna un id a cada petición.

    Fija el id en ``request_id_var`` durante toda la petición (los logs que
    se emitan dentro lo llevan) y lo devuelve en la cabecera
    ``X-Request-ID``. Si el cliente trae ya un ``X-Request-ID`` con formato
    seguro se reutiliza, para poder correlacionar con el proxy inverso.

    Es ASGI puro (no ``BaseHTTPMiddleware``) y debe añadirse el último, de
    forma que quede el más externo: así el contexto cubre también al resto de
    middlewares y al access log de uvicorn, que se emite dentro de ``send``.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return

        incoming = Headers(scope=scope).get(REQUEST_ID_HEADER.lower())
        if incoming and _SAFE_REQUEST_ID.match(incoming):
            request_id = incoming
        else:
            request_id = uuid.uuid4().hex

        async def send_with_request_id(message: Message) -> None:
            if message["type"] == "http.response.start":
                MutableHeaders(scope=message).append(REQUEST_ID_HEADER, request_id)
            await send(message)

        token = request_id_var.set(request_id)
        try:
            await self.app(scope, receive, send_with_request_id)
        finally:
            request_id_var.reset(token)
