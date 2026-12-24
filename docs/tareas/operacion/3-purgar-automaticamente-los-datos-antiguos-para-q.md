# Purgar automáticamente los datos antiguos

## Qué cambia
- Un trabajo periódico (diario) borra de la BD las ofensas con más de 90 días (retención decidida en la pregunta operacion#2).
- Se cuelga del ciclo de mantenimiento existente (`_block_maintenance_loop` en `mimosa/web/app.py`) o de un hilo propio equivalente; el borrado va por lotes (p. ej. 10.000 filas por transacción) para no bloquear SQLite en un host de 1 GB de RAM.
- La retención queda configurable (variable de entorno o settings), por defecto 90 días.
- La tabla que crece es `offenses` (esquema en `mimosa/core/storage.py`); los perfiles `ip_profiles` son agregados por IP y no se purgan en esta tarea.

## Qué queda fuera
- VACUUM/compactación automática del fichero: el espacio borrado se reutiliza; compactar exige parada y ya se hizo a mano (operacion#7).
- Migración a Postgres y purga del historial de bloqueos.

## Decidido
- Retención de 90 días (operacion#2, contestada el 24-12-2026).
- Borrado por lotes y fuera de la ruta de las peticiones web.
- **Los atacantes habituales no se purgan** (usuario, 24-12-2026): las ofensas
  de una IP que cuenta como atacante habitual se conservan aunque superen la
  retención. Criterio «habitual»: el mismo umbral que la regla por defecto
  «Sospechosos habituales», 4 o más bloqueos totales acumulados
  (`min_blocks_total=4` en `mimosa/web/app.py`, defaults de reglas).
  El umbral queda configurable junto a la retención (p. ej.
  `MIMOSA_PURGE_EXEMPT_MIN_BLOCKS`, por defecto 4).

## Contexto de volumen (24-12-2026)
- Tras la purga manual (operacion#7): 9,29 M de ofensas en la BD y solo 258 k
  eran de más de 90 días (~100 k ofensas/día). La retención evita el
  crecimiento sin límite pero no reducirá el fichero actual.
