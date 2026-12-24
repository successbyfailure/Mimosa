---
nombre: Datos
siguiente: 3
---

- #1 [problema] La base de datos crece sin límite: sin retención automática hay que purgarla a mano cada pocos meses
  - comprobado: 2026-12-23
  - enlaces: operacion#3, operacion#5, mimosa/core/storage.py
  SQLite en `data/mimosa.db` acumula ofensas sin purga: en julio de 2026 llegó a 2,1 GB, se purgó a mano (DELETE de ofensas de más de 3 meses + `VACUUM`) hasta 288 MB, y en diciembre de 2026 ya iba por **14 GB** — en un host con 1 GB de RAM. Mientras no exista el job de retención (operacion#3), toca repetir esa purga periódicamente. Además hay errores esporádicos `sqlite3.OperationalError: database is locked` que abortan el mantenimiento de bloqueos, y en julio se midió deriva entre la BD y el alias de pfSense (266 bloqueos activos vs 72 IPs en el alias).

- #2 [aprendizaje] SQLite ignora la PK en «WHERE id > ? GROUP BY plugin»: recorre el índice de plugin entero; el delta se agrega en Python
  - comprobado: 2026-12-24
  - enlaces: mimosa/core/offenses.py, tareas observabilidad#2
  Para el contador incremental de ofensas por plugin de /metrics, `SELECT plugin, COUNT(*) FROM offenses WHERE id > ? GROUP BY plugin` parecía barato, pero EXPLAIN QUERY PLAN muestra que SQLite elige `SCAN ... COVERING INDEX idx_offenses_plugin_created` y recorre el índice entero (9M entradas) en cada scrape, ignorando el rango por rowid. `NOT INDEXED` lo forzaría pero no es portable a Postgres. Solución en `OffenseStore.counts_by_plugin_since_id`: la primera pasada hace el GROUP BY completo (una vez por proceso, por índice covering) y las siguientes leen solo las filas nuevas con `SELECT id, plugin FROM offenses WHERE id > ?` (SEARCH por PRIMARY KEY) y agregan en Python. Comprobar siempre con EXPLAIN QUERY PLAN las queries que corren en cada scrape.
