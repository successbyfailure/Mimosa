"""Tarea ui#1: la UI antigua (plantillas Jinja) se retiró; solo se sirve la SPA.

Comprueba que `/`, `/admin` y `/login` siguen sirviendo la SPA de SvelteKit,
que `/static/chart.umd.min.js` (lo carga ChartCanvas) se sigue sirviendo, y
que no queda rastro de las plantillas Jinja retiradas.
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
from mimosa.web.app import create_app
from mimosa.web.auth import UserStore

REPO_ROOT = Path(__file__).resolve().parents[1]
UI_ROOT = REPO_ROOT / "mimosa" / "web" / "static" / "ui"
SPA_SENTINEL = "<!-- mimosa spa -->"


@pytest.fixture()
def ui_build() -> Iterator[None]:
    """Garantiza un build de la SPA en ui_root.

    El build real (mimosa/web/static/ui/) está gitignorado y no existe en un
    worktree limpio; si falta, crea un index.html mínimo y lo retira al final.
    No toca nada si hay un build real.
    """
    index_path = UI_ROOT / "index.html"
    created = False
    if not index_path.exists():
        UI_ROOT.mkdir(parents=True, exist_ok=True)
        index_path.write_text(f"<html>{SPA_SENTINEL}</html>", encoding="utf-8")
        created = True
    yield
    if created:
        index_path.unlink()


@pytest.fixture()
def app(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ui_build: None):
    monkeypatch.setenv("MIMOSA_DISABLE_PLUGINS", "true")
    monkeypatch.delenv("MIMOSA_UNBLOCK_PORT", raising=False)
    db_path = tmp_path / "mimosa.db"
    offense_store = OffenseStore(db_path=db_path)
    user_store = UserStore(path=tmp_path / "users.json")

    with patch("mimosa.web.app.UserStore", lambda: user_store):
        return create_app(
            offense_store=offense_store,
            block_manager=BlockManager(db_path=db_path),
            proxytrap_stats_path=tmp_path / "proxytrap.json",
            portdetector_stats_path=tmp_path / "portdetector.json",
        )


@pytest.fixture()
def client(app) -> Iterator[TestClient]:
    with TestClient(app) as client:
        yield client


@pytest.mark.parametrize("ruta", ["/", "/admin", "/login"])
def test_rutas_de_ui_sirven_la_spa(client: TestClient, ruta: str) -> None:
    response = client.get(ruta)
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    # Viene del build de la SPA (ui_root), no de las plantillas Jinja retiradas.
    assert SPA_SENTINEL in response.text or "_app/immutable" in response.text


def test_chart_js_se_sigue_sirviendo(client: TestClient) -> None:
    response = client.get("/static/chart.umd.min.js")
    assert response.status_code == 200
    assert "javascript" in response.headers["content-type"]


def test_no_quedan_plantillas_jinja() -> None:
    assert not (REPO_ROOT / "mimosa" / "web" / "templates").exists()
    requirements = (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8")
    assert "jinja2" not in requirements
