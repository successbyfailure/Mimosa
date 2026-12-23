---
nombre: Operación en producción
objetivo: Que el servicio real siga sano: base de datos contenida y bloqueos coherentes con el firewall
prioridad: P0
estado: activa
creada: 2026-12-23
siguiente: 7
---

- [ ] #1 Dejar de resucitar bloqueos caducados o duplicados al reiniciar
  - estado: en_curso
  - complejidad: media
  - porque: Al arrancar se recargaban como activos bloqueos ya caducados o repetidos y la lista divergía del firewall
  - comprobar: pytest tests/test_blocking.py tests/test_pfrest.py pasa y tras reiniciar no reaparecen bloqueos caducados
  - zona: mimosa/core/blocking.py, mimosa/core/pfrest.py, mimosa/core/storage.py, tests
  - nota: El arreglo ya está escrito en el árbol de trabajo, sin commitear: desactiva caducados y duplicados al cargar y al bloquear, evita un apply doble en pfSense, aplaza el backfill mensual hasta crear las tablas y sube la versión a 1.12.8 con tests nuevos.
  - revisar: 2026-12-23 · Cambios sin commitear de una sesión anterior; falta ejecutar sus tests, commitear y desplegar.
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
