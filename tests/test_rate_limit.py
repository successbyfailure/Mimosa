"""Tarea seguridad#1: límite de intentos de autenticación fallidos por IP.

Tras N fallos de login (o de token de API) desde la misma IP dentro de la
ventana, la IP recibe 429 con ``Retry-After`` durante el castigo; los intentos
correctos no cuentan y, pasado el castigo, se vuelve a aceptar. El reloj del
limitador es inyectable para no dormir en los tests.
"""
from __future__ import annotations

from pathlib import Path
from typing import Iterator
from unittest.mock import patch

import pytest
from starlette.testclient import TestClient

import conftest  # noqa: F401 - añade la raíz del repo al sys.path

from mimosa.core.blocking import BlockManager
from mimosa.core.offenses import OffenseStore
from mimosa.core.plugins import PluginConfigStore
from mimosa.core.rate_limit import FailureRateLimiter
from mimosa.web.app import create_app
from mimosa.web.auth import UserStore

IP_ATACANTE = "203.0.113.9"
IP_VECINA = "203.0.113.10"
SECRETO_NPM = "secreto-npm-de-prueba"


class RelojFalso:
    def __init__(self, inicio: float = 1_000.0) -> None:
        self.ahora = inicio

    def __call__(self) -> float:
        return self.ahora

    def avanza(self, segundos: float) -> None:
        self.ahora += segundos


# --------------------------- FailureRateLimiter ---------------------------


def test_limitador_ventana_deslizante_y_castigo() -> None:
    reloj = RelojFalso()
    limitador = FailureRateLimiter(
        max_failures=3, window_seconds=60, penalty_seconds=300, clock=reloj
    )
    # Fallos espaciados más que la ventana no castigan.
    for _ in range(5):
        limitador.register_failure("ip")
        reloj.avanza(61)
    assert limitador.retry_after("ip") is None

    # Tres fallos dentro de la ventana castigan el tiempo configurado.
    for _ in range(3):
        limitador.register_failure("ip")
    assert limitador.retry_after("ip") == pytest.approx(300)

    # Pasado el castigo se vuelve a aceptar y los contadores están limpios.
    reloj.avanza(301)
    assert limitador.retry_after("ip") is None
    limitador.register_failure("ip")
    assert limitador.retry_after("ip") is None


# -------------------------------- app web --------------------------------


@pytest.fixture()
def entorno(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[dict]:
    monkeypatch.setenv("MIMOSA_DISABLE_PLUGINS", "true")
    monkeypatch.delenv("MIMOSA_UNBLOCK_PORT", raising=False)
    db_path = tmp_path / "mimosa.db"
    offense_store = OffenseStore(db_path=db_path)
    user_store = UserStore(path=tmp_path / "users.json")  # siembra mimosa/mimosa

    plugin_store = PluginConfigStore(db_path=db_path)
    npm_config = plugin_store.get_mimosanpm()
    npm_config.enabled = True
    npm_config.shared_secret = SECRETO_NPM
    plugin_store.update_mimosanpm(npm_config)

    with patch("mimosa.web.app.UserStore", lambda: user_store):
        app = create_app(
            offense_store=offense_store,
            block_manager=BlockManager(db_path=db_path),
            proxytrap_stats_path=tmp_path / "proxytrap.json",
            portdetector_stats_path=tmp_path / "portdetector.json",
        )
    reloj = RelojFalso()
    app.state.auth_rate_limiter.clock = reloj
    yield {"app": app, "reloj": reloj}


def _login(client: TestClient, password: str):
    return client.post(
        "/api/auth/login", json={"username": "mimosa", "password": password}
    )


def test_login_devuelve_429_tras_cinco_fallos_y_se_recupera(entorno: dict) -> None:
    client = TestClient(entorno["app"], client=(IP_ATACANTE, 50000))
    for _ in range(5):
        assert _login(client, "incorrecta").status_code == 401

    response = _login(client, "incorrecta")
    assert response.status_code == 429
    assert response.headers["Retry-After"] == "300"

    # Durante el castigo ni siquiera la contraseña correcta entra.
    assert _login(client, "mimosa").status_code == 429

    # Pasado el castigo, el login correcto vuelve a funcionar.
    entorno["reloj"].avanza(301)
    assert _login(client, "mimosa").status_code == 200


def test_fallos_fuera_de_la_ventana_no_castigan(entorno: dict) -> None:
    client = TestClient(entorno["app"], client=(IP_ATACANTE, 50000))
    for _ in range(8):
        assert _login(client, "incorrecta").status_code == 401
        entorno["reloj"].avanza(61)
    assert _login(client, "mimosa").status_code == 200


def test_logins_correctos_no_cuentan_para_el_limite(entorno: dict) -> None:
    client = TestClient(entorno["app"], client=(IP_ATACANTE, 50000))
    for _ in range(10):
        assert _login(client, "mimosa").status_code == 200
    # Cuatro fallos tras muchos aciertos siguen por debajo del umbral.
    for _ in range(4):
        assert _login(client, "incorrecta").status_code == 401
    assert _login(client, "mimosa").status_code == 200


def test_el_castigo_no_afecta_a_otras_ips(entorno: dict) -> None:
    atacante = TestClient(entorno["app"], client=(IP_ATACANTE, 50000))
    vecino = TestClient(entorno["app"], client=(IP_VECINA, 50000))
    for _ in range(6):
        _login(atacante, "incorrecta")
    assert _login(atacante, "incorrecta").status_code == 429
    assert _login(vecino, "mimosa").status_code == 200


def _ingest(client: TestClient, token: str | None):
    headers = {"X-Mimosa-Token": token} if token else {}
    return client.post(
        "/api/plugins/mimosanpm/ingest",
        json={"alerts": [{"source_ip": "198.51.100.7", "host": "ejemplo.org"}]},
        headers=headers,
    )


def test_ingest_mimosanpm_429_tras_rafaga_de_tokens_invalidos(entorno: dict) -> None:
    client = TestClient(entorno["app"], client=(IP_ATACANTE, 50000))
    for _ in range(5):
        assert _ingest(client, "token-malo").status_code == 401

    response = _ingest(client, "token-malo")
    assert response.status_code == 429
    assert response.headers["Retry-After"] == "300"

    # Pasado el castigo, el token correcto vuelve a entrar.
    entorno["reloj"].avanza(301)
    assert _ingest(client, SECRETO_NPM).status_code == 202


def test_ingest_sin_token_no_cuenta_para_el_limite(entorno: dict) -> None:
    client = TestClient(entorno["app"], client=(IP_ATACANTE, 50000))
    for _ in range(10):
        assert _ingest(client, None).status_code == 401
    assert _ingest(client, SECRETO_NPM).status_code == 202


def test_homeassistant_429_tras_rafaga_de_tokens_invalidos(entorno: dict) -> None:
    client = TestClient(entorno["app"], client=(IP_ATACANTE, 50000))
    for _ in range(5):
        response = client.get(
            "/api/homeassistant/stats",
            headers={"Authorization": "Bearer token-malo"},
        )
        assert response.status_code == 401

    response = client.get(
        "/api/homeassistant/stats",
        headers={"Authorization": "Bearer token-malo"},
    )
    assert response.status_code == 429
    assert response.headers["Retry-After"] == "300"
