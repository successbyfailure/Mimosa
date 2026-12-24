---
nombre: Observabilidad
objetivo: Saber cómo está el servicio sin entrar a mirarlo: salud, métricas y logs
prioridad: P2
estado: activa
creada: 2026-12-23
siguiente: 4
---

- [ ] #1 Dar un punto de salud para vigilar el servicio desde fuera
  - estado: lista
  - complejidad: media
  - porque: No hay forma barata de saber si el firewall, la BD y los plugins están bien; un chequeo permitiría alertar al caerse
  - comprobar: curl sin sesión a /healthz devuelve 200 con el estado por componente (BD, mantenimiento, último sync) y 503 si la BD falla; test en la suite
  - zona: mimosa/web/app.py, tests
  - ref: PROXIMOS_PASOS.md
  - actualizada: 2026-12-24
- [ ] #2 Exportar métricas para Prometheus y montar paneles
  - estado: lista
  - complejidad: media
  - porque: El roadmap lo propone para ver tasas de bloqueo y latencias del firewall sin entrar en la app
  - comprobar: GET /metrics expone en formato Prometheus contadores de ofensas por plugin, bloqueos activos y estado/edad del último sync; test en la suite; un scrape real lo lee sin sesión
  - zona: mimosa/web/app.py, requirements.txt, env.example, tests
  - ref: PROXIMOS_PASOS.md
  - actualizada: 2026-12-24
- [ ] #3 Pasar los logs a formato estructurado
  - estado: lista
  - complejidad: media
  - porque: El roadmap propone JSON con identificadores de traza para poder ingerir y correlar los logs
  - comprobar: Con MIMOSA_LOG_JSON=1 cada línea del log es JSON válido con timestamp, nivel, logger, mensaje e id de petición; sin la variable, el formato actual; test en la suite
  - zona: mimosa/web/app.py, env.example, docs, tests
  - ref: PROXIMOS_PASOS.md
  - actualizada: 2026-12-24
