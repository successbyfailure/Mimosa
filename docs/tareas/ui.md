---
nombre: Interfaz web
objetivo: Rematar la migración a la UI nueva en SvelteKit retirando lo que quedó muerto de la antigua
prioridad: P2
estado: activa
creada: 2026-12-23
siguiente: 2
---

- [x] #1 Retirar la interfaz antigua, que ya no se sirve
  - complejidad: baja
  - porque: El servidor solo sirve ya la UI nueva; las plantillas y estáticos antiguos son código muerto que confunde y abulta
  - comprobar: grep de TemplateResponse y de los .html retirados devuelve cero usos; pytest en verde; la UI nueva sigue sirviendo /, /admin y el login; /static/chart.umd.min.js se sigue sirviendo
  - zona: mimosa/web/templates, mimosa/web/app.py
  - nota: Integrada en main como dff1dda (cherry-pick de 6a2a1af). Verificado de primera mano: tests/test_spa_serving.py 5 passed en el worktree y ni Dockerfile ni docker-compose.yml referencian templates/jinja. Retiradas mimosa/web/templates/ (4.699 líneas muertas) y la dependencia jinja2; /static/chart.umd.min.js conservado (lo usa la SPA). El test de guardia fija que no vuelvan plantillas ni jinja2. La UI real en producción se comprueba al desplegar la 1.15.0.
  - por: fulcrum:b9101e34-e75a-4044-b984-08c5262b450f
  - hecho: 2026-12-24 · 6a2a1af
  - actualizada: 2026-12-24
