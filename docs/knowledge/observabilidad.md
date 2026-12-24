---
nombre: observabilidad
siguiente: 3
---

- #1 [aprendizaje] El bucle de mantenimiento pisa timestamps que un test acaba de envejecer
  - comprobado: 2026-12-24
  - enlaces: observabilidad#1, 778a0a7
  En tests de /healthz con TestClient hay que usarlo como context manager para que corra el startup (y arranque el bucle de mantenimiento), y esperar a que termine su primera pasada (app.state.block_maintenance_last_run deja de ser None) antes de envejecer ese timestamp para simular mantenimiento parado: si no, la primera pasada lo sobreescribe y el test ve 200 en vez de 503. La BD se comprueba vía app.state.database (expuesta a propósito para poder sustituirla por una rota en tests).

- #2 [aprendizaje] uvicorn configura el logging en Config.__init__, antes de importar la app
  - comprobado: 2026-12-24
  - enlaces: observabilidad#3, a797ae7
  Por eso el setup JSON se llama al importar mimosa/web/app.py y prevalece sobre los handlers de uvicorn. Ojo: cualquier uvicorn.Config secundario (servidor de desbloqueo) reaplica el dictConfig por defecto; en modo JSON hay que pasarle log_config=None. Detalle en operacion#5.
