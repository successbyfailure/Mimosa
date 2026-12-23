---
nombre: Despliegue
siguiente: 2
---

- #1 [referencia] Este checkout es producción: la web real escucha en el 6000 y los puertos 8000/8080/3000/5000/8001 son trampas
  - comprobado: 2026-12-23
  - enlaces: env.example, docker-compose.yml
  Mimosa corre en este mismo host (VM Debian `mimosa`, 1 GB RAM + 4 GB swap, 10.0.8.148) como contenedor docker con `network_mode: host`, y `data/` contiene la BD real. La web escucha en el **6000** (`MIMOSA_PORT`, ver env.example), proxytrap en 6001 y el portal de desbloqueo en 6002. Los puertos 8000/8001/3000/5000/8080 son **trampas del portdetector**: conectarse a ellos genera ofensas y puede bloquearte — nada de `curl` de diagnóstico contra ellos (el 8000 que cita AGENTS.md es solo el default de desarrollo con uvicorn). UI pública: https://mimosa.mksmad.org vía Nginx Proxy Manager. Firewall gestionado: pfSense en https://10.0.0.1 (API v2, aliases `mimosa_temporal_list`/`mimosa_blacklist`/`mimosa_whitelist`).
