---
nombre: operacion
siguiente: 4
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
