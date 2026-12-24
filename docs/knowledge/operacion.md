---
nombre: operacion
siguiente: 6
---

- #1 [aprendizaje] Los parámetros de control de la API v2 de pfSense (apply, append…) van en el body según el content-type
  - comprobado: 2026-12-23
  - enlaces: operacion#1, 75ae076, 298a2dd, 1e34af9
  La doc de pfrest prohíbe mezclar body JSON con query string; el OpenAPI del PATCH /firewall/alias no declara query params. apply=true como query param no está documentado y puede dejar el cambio «pendiente de aplicar». Detalle en docs/knowledge/firewalls.md (firewalls#1).

- #2 [aprendizaje] VACUUM de la BD grande: temporal a disco y mejor VACUUM INTO
  - comprobado: 2026-12-24
  - enlaces: operacion#7
  SQLite escribe el temporal del VACUUM en /tmp, que en este host no aguanta una BD de 14 GB: «database or disk is full» aunque el disco tenga sitio. Funciona VACUUM INTO un fichero junto a la BD + integrity_check + intercambio, con el contenedor parado (~85 min para 14 GB). El proceso debe lanzarse con setsid/nohup y un trap que rearranque el contenedor: un reinicio de Fulcrum mató el primer intento y dejó producción caída.

- #3 [aprendizaje] La suite no puede correrse en el checkout de producción
  - comprobado: 2026-12-24
  - enlaces: operacion#5
  Los tests levantan la app al importar y, con el .env real presente, el primer módulo se liga los puertos trampa de verdad y el resto falla con «Address already in use» (y con el contenedor arriba chocan contra él). La suite se pasa en un worktree limpio sin .env: git worktree add .worktrees/x HEAD && pytest allí. Con 1 GB de RAM, sin ulimit -v agresivo: por debajo de ~768 MB pytest muere con MemoryError interno.

- #4 [problema] forget_inactive_ips borra bloqueos de IPs sin ofensa registrada (last_offense_at NULL): tests flaky y posible pérdida de bloqueos manuales
  - comprobado: 2026-12-24
  - enlaces: mimosa/core/blocking.py:526, tests/test_metrics.py
  `BlockManager.forget_inactive_ips` (lo lanza el mantenimiento en cada pasada si ip_forget_days>0, por defecto 180) borra perfiles con `last_offense_at IS NULL OR < cutoff`, y con ellos sus filas de blocks y la caché en memoria. Una IP bloqueada sin ofensa previa (bloqueo manual, o un test que hace block_manager.add sin record de ofensa) tiene last_offense_at NULL y el mantenimiento la olvida en su siguiente pasada. En tests con TestClient esto es una carrera con el mantenimiento del arranque: recuentos de bloqueos intermitentemente menores (lo sufrió tests/test_metrics.py; se evita con `manager.ip_forget_days = 0` en la fixture). En producción conviene revisar si un bloqueo manual sin ofensas debe sobrevivir al mantenimiento: hoy no sobrevive.

- #5 [receta] Logs JSON: MIMOSA_LOG_JSON=1 y por qué se configura al importar la app
  - comprobado: 2026-12-24
  - enlaces: mimosa/web/logging_setup.py, tareas/observabilidad#3
  Con MIMOSA_LOG_JSON=1 cada línea de log (incluidos los access logs de uvicorn) sale como JSON con timestamp, nivel, logger, mensaje, request_id y excepción; cada respuesta devuelve X-Request-ID (se reutiliza el entrante si es seguro). Sin la variable, formato de uvicorn intacto.

  Dos sutilezas que costó fijar:
  - uvicorn configura sus loggers en Config.__init__, ANTES de importar la app; por eso setup_logging() se llama a nivel de módulo en mimosa/web/app.py y puede pisarle los handlers (uvicorn/uvicorn.error/uvicorn.access pasan a propagate=True hacia el root con JsonFormatter).
  - Cualquier uvicorn.Config secundario (el servidor de desbloqueo de MIMOSA_UNBLOCK_PORT) reaplica el dictConfig por defecto y devolvería los loggers compartidos al formato plano: en modo JSON se le pasa log_config=None.

  El request_id viaja en un ContextVar que fija RequestIdMiddleware (ASGI puro, añadido el último = el más externo); el access log de uvicorn se emite dentro de send(), en ese mismo contexto, y por eso lo lleva. Todo en mimosa/web/logging_setup.py.
