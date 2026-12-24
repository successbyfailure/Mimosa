---
nombre: Interfaz web
siguiente: 3
---

- #1 [decision] La interfaz es una SPA SvelteKit servida por FastAPI; las plantillas antiguas se retiraron
  - comprobado: 2026-12-24
  - enlaces: ADR-0001, ui#1, mimosa/web/app.py, tests/test_spa_serving.py
  La UI vive en `mimosa-ui/` (SvelteKit + TypeScript) y su build se copia a `mimosa/web/static/ui/`, que FastAPI sirve con un catch-all (`spa_entry` en mimosa/web/app.py). Las plantillas Jinja de `mimosa/web/templates/` se retiraron en la tarea ui#1 (y `jinja2` de requirements.txt): cualquier cambio de UI va en `mimosa-ui/` y requiere `npm run build`. Ojo: `/static/chart.umd.min.js` sí lo usa la SPA (ChartCanvas), y el build de `ui/` está gitignorado (en un worktree limpio no existe; `tests/test_spa_serving.py` crea uno mínimo si falta). El porqué y las alternativas, en el ADR-0001.

- #2 [aprendizaje] El build de la SPA (mimosa/web/static/ui/) está gitignorado: en un worktree limpio no existe y spa_entry devuelve 404
  - comprobado: 2026-12-24
  - enlaces: ui#1, 6a2a1af
  ui_root se resuelve en create_app como Path(__file__).parent/static/ui, así que un worktree recién creado sirve 404 en /, /admin y /login aunque el código esté bien. tests/test_spa_serving.py lo cubre creando un index.html mínimo si falta (y limpiándolo); chart.umd.min.js sí está trackeado en git, por eso /static siempre funciona.
