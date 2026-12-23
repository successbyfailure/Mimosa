---
nombre: Datos
siguiente: 2
---

- #1 [problema] La base de datos crece sin límite: sin retención automática hay que purgarla a mano cada pocos meses
  - comprobado: 2026-12-23
  - enlaces: operacion#3, operacion#5, mimosa/core/storage.py
  SQLite en `data/mimosa.db` acumula ofensas sin purga: en julio de 2026 llegó a 2,1 GB, se purgó a mano (DELETE de ofensas de más de 3 meses + `VACUUM`) hasta 288 MB, y en diciembre de 2026 ya iba por **14 GB** — en un host con 1 GB de RAM. Mientras no exista el job de retención (operacion#3), toca repetir esa purga periódicamente. Además hay errores esporádicos `sqlite3.OperationalError: database is locked` que abortan el mantenimiento de bloqueos, y en julio se midió deriva entre la BD y el alias de pfSense (266 bloqueos activos vs 72 IPs en el alias).
