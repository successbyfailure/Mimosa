---
nombre: Operación en producción
objetivo: Que el servicio real siga sano: base de datos contenida y bloqueos coherentes con el firewall
prioridad: P0
estado: activa
creada: 2026-12-23
siguiente: 8
---

- [ ] #1 Dejar de resucitar bloqueos caducados o duplicados al reiniciar
  - estado: en_curso
  - complejidad: media
  - porque: Al arrancar se recargaban como activos bloqueos ya caducados o repetidos y la lista divergía del firewall
  - comprobar: pytest tests/test_blocking.py tests/test_pfrest.py pasa y tras reiniciar no reaparecen bloqueos caducados
  - zona: mimosa/core/blocking.py, mimosa/core/pfrest.py, mimosa/core/storage.py, tests
  - nota: El arreglo ya está escrito en el árbol de trabajo, sin commitear. OJO: la revisión Fable del diff (23-12-2026) encontró 4 fallos importantes que corregir ANTES de commitear/desplegar: (1) pfrest.py:459 — _update_alias quitó apply_changes() y manda apply=true como query param en el PATCH, pero la API v2 de pfSense lee los parámetros de control del body: el bloqueo puede quedar pendiente sin aplicar; (2) blocking.py:411 — remove() recorre reversed(_history) pero tras _load_state el historial viene DESC, así que estampa la fila más vieja y la activa queda activa para siempre; (3) blocking.py:261 — el UPDATE de limpieza persiste expires_at futuro como removed_at en duplicados no caducados; (4) blocking.py:256 — _load_state ahora escribe en __init__: un «database is locked» al arrancar tumba la app entera.
  - por: fulcrum:9e19e6a0-b1ea-4f15-8073-e2ceaabfa7df
  - revisar: 2026-12-23 · la sesión terminó su turno sin cerrarla
  - actualizada: 2026-12-23
- [ ] #2 ¿Cuánto histórico de ofensas conservamos en la base de datos?
  - tipo: pregunta
  - porque: La purga automática necesita saber qué se puede borrar; la BD ha vuelto a crecer hasta 14 GB en un host con 1 GB de RAM
  - opciones: 90 días (recomendada) — la BD se queda en unos cientos de MB y conserva el histórico que usan las vistas | 30 días — mínimo espacio, se pierde la tendencia mensual | Conservarlo todo — habría que mover el histórico a otro sitio (p. ej. Postgres) antes de purgar
  - actualizada: 2026-12-23
- [ ] #3 Purgar automáticamente los datos antiguos para que la base de datos deje de crecer sin límite
  - complejidad: media
  - porque: Sin retención la BD pasó de 288 MB (purga de julio 2026) a 14 GB en diciembre y ahoga el host
  - comprobar: Tras el job, las ofensas más antiguas que la retención desaparecen y el fichero de la BD deja de crecer entre semanas
  - zona: mimosa/core/storage.py, mimosa/tasks
  - espera: #2
  - actualizada: 2026-12-23
- [ ] #4 ¿Borramos la copia de seguridad de la base de datos de julio (2,1 GB)?
  - tipo: pregunta
  - porque: Quedó como respaldo de la purga de julio de 2026 y sigue ocupando 2,1 GB de disco en el host
  - nota: Es data/mimosa.db.bak-20260706-1024 en este host.
  - opciones: Borrarla (recomendada) — se liberan 2,1 GB; la BD actual lleva meses funcionando sin necesitarla | Conservarla — sigue ocupando 2,1 GB por si hiciera falta el histórico purgado
  - actualizada: 2026-12-23
- [ ] #5 Comprobar que los bloqueos guardados y los del firewall vuelven a cuadrar
  - porque: En julio había 266 bloqueos activos en la BD frente a 72 IPs en el alias de pfSense, con cientos de intentos de desbloqueo fallidos
  - zona: mimosa/core/blocking.py, mimosa/core/pfrest.py
  - espera: #1
  - actualizada: 2026-12-23
- [ ] #6 Escribir la guía de despliegue y recuperación del servicio
  - estado: borrador
  - porque: Si el host muere, restaurar Mimosa depende hoy de la memoria de alguien; el roadmap ya la pedía
  - ref: PROXIMOS_PASOS.md
  - actualizada: 2026-12-23
- [ ] #7 Purga manual de la BD de producción (14 GB), con parada breve del servicio
  - estado: en_curso
  - complejidad: media
  - porque: La BD ahoga el host de 1 GB ya; la retención automática (#3) espera una decisión y no llega a tiempo.
  - comprobar: Ofensas >90 días borradas, VACUUM e integrity_check ok, contenedor arrancado y la web del 6000 respondiendo.
  - zona: data/mimosa.db
  - nota: Mismo criterio que la purga de julio (90 días, la opción recomendada en la pregunta #2; la purga puntual no prejuzga la decisión de retención). Copia previa en data/mimosa.db.bak-20261223. Log en /home/sauron/purge-20261223.log.
  - por: fulcrum:e6fcb9c8-af04-4f5d-9281-803dada99d6d
  - actualizada: 2026-12-23
