---
nombre: Observabilidad
objetivo: Saber cómo está el servicio sin entrar a mirarlo: salud, métricas y logs
prioridad: P2
estado: activa
creada: 2026-12-23
siguiente: 4
---

- [x] #1 Dar un punto de salud para vigilar el servicio desde fuera
  - complejidad: media
  - porque: No hay forma barata de saber si el firewall, la BD y los plugins están bien; un chequeo permitiría alertar al caerse
  - comprobar: curl sin sesión a /healthz devuelve 200 con el estado por componente (BD, mantenimiento, último sync) y 503 si la BD falla; test en la suite
  - zona: mimosa/web/app.py, tests
  - nota: Integrada en main como f6ea2e9 (cherry-pick de 778a0a7). Verificado de primera mano: tests/test_healthz.py 4 passed en el worktree; producción intacta tras la verificación manual del coder (solo los uvicorn del contenedor, web :6000 → 200). GET /healthz público: BD (SELECT 1), mantenimiento vivo + edad, edad del último sync (informativa, sin tocar el firewall), plugins; 503 si la BD falla o el mantenimiento se para. El curl sin sesión contra producción se comprueba al desplegar la 1.15.0.
  - ref: PROXIMOS_PASOS.md
  - por: fulcrum:cfa88662-bafd-4cb2-883f-73a89ab15c0f
  - hecho: 2026-12-24 · 778a0a7
  - actualizada: 2026-12-24
- [x] #2 Exportar métricas para Prometheus y montar paneles
  - complejidad: media
  - porque: El roadmap lo propone para ver tasas de bloqueo y latencias del firewall sin entrar en la app
  - comprobar: GET /metrics expone en formato Prometheus contadores de ofensas por plugin, bloqueos activos y estado/edad del último sync; test en la suite; un scrape real lo lee sin sesión
  - zona: mimosa/web/app.py, requirements.txt, env.example, tests
  - nota: Integrada en main como 35a4225 (cherry-pick de d9e8da3). Verificado de primera mano: tests/test_metrics.py 5 passed en el worktree y el JSON del dashboard de Grafana (docs/grafana-dashboard-mimosa.json) parsea. GET /metrics público con prometheus_client: ofensas por plugin (agregación incremental, planes comprobados con EXPLAIN), bloqueos activos, estado/edad/latencia del sync, tamaño de la BD. El scrape contra la BD real de ~9M filas se comprueba al desplegar la 1.15.0. Hallazgo colateral apuntado como borrador operacion#10 (el mantenimiento borra bloqueos de IPs sin last_offense_at).
  - ref: PROXIMOS_PASOS.md
  - por: fulcrum:132cd7b0-1fe0-422e-98e1-7297d86da116
  - hecho: 2026-12-24 · d9e8da3
  - actualizada: 2026-12-24
- [x] #3 Pasar los logs a formato estructurado
  - complejidad: media
  - porque: El roadmap propone JSON con identificadores de traza para poder ingerir y correlar los logs
  - comprobar: Con MIMOSA_LOG_JSON=1 cada línea del log es JSON válido con timestamp, nivel, logger, mensaje e id de petición; sin la variable, el formato actual; test en la suite
  - zona: mimosa/web/app.py, env.example, docs, tests
  - nota: Integrada en main como f340f2a (cherry-pick de a797ae7). Verificado de primera mano: tests/test_logging_json.py 6 passed en el worktree; sin procesos de prueba sueltos y web :6000 → 200. MIMOSA_LOG_JSON=1 → cada línea JSON (timestamp, nivel, logger, mensaje, excepción) con request_id propagado y devuelto en X-Request-ID (reutiliza el del proxy si está saneado); sin la variable, el formato de uvicorn intacto. El coder lo verificó además de punta a punta con uvicorn real en puerto temporal. Sin dependencias nuevas.
  - ref: PROXIMOS_PASOS.md
  - por: fulcrum:edaf46c6-22e2-4eca-b458-dae4d65f901e
  - hecho: 2026-12-24 · a797ae7
  - actualizada: 2026-12-24
