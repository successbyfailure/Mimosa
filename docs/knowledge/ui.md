---
nombre: Interfaz web
siguiente: 2
---

- #1 [decision] La interfaz es una SPA SvelteKit servida por FastAPI; las plantillas antiguas son código muerto
  - comprobado: 2026-12-23
  - enlaces: ADR-0001, ui#1, mimosa/web/app.py
  La UI vive en `mimosa-ui/` (SvelteKit + TypeScript) y su build se copia a `mimosa/web/static/ui/`, que FastAPI sirve con un catch-all (`spa_entry` en mimosa/web/app.py). Las plantillas Jinja de `mimosa/web/templates/` ya no se sirven: no las edites, cualquier cambio de UI va en `mimosa-ui/` y requiere `npm run build`. El porqué y las alternativas, en el ADR-0001.
