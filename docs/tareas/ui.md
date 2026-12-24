---
nombre: Interfaz web
objetivo: Rematar la migración a la UI nueva en SvelteKit retirando lo que quedó muerto de la antigua
prioridad: P2
estado: activa
creada: 2026-12-23
siguiente: 2
---

- [ ] #1 Retirar la interfaz antigua, que ya no se sirve
  - estado: lista
  - complejidad: baja
  - porque: El servidor solo sirve ya la UI nueva; las plantillas y estáticos antiguos son código muerto que confunde y abulta
  - comprobar: grep de TemplateResponse y de los .html retirados devuelve cero usos; pytest en verde; la UI nueva sigue sirviendo /, /admin y el login; /static/chart.umd.min.js se sigue sirviendo
  - zona: mimosa/web/templates, mimosa/web/app.py
  - nota: Verificado el 24-12-2026: ningún código referencia TemplateResponse ni los .html de mimosa/web/templates (admin, base, dashboard, landing, login). OJO: /static/chart.umd.min.js SÍ lo carga la SPA nueva (ChartCanvas) — no retirarlo.
  - actualizada: 2026-12-24
