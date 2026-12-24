# Arquitectura de Mimosa (como está montada hoy)

Estado a 2026-12-24 (versión 1.15.0). Describe lo que hay, no el objetivo del
plan de capas (tarea arquitectura#2): cuando ese plan mueva piezas, este
documento se actualiza.

Mimosa es un núcleo de defensa para homelabs: recibe **ofensas** (conexiones o
peticiones sospechosas) de sus plugins, las evalúa contra **reglas** y aplica
**bloqueos temporales** de IP en un firewall OPNsense o pfSense a través de
**aliases**.

## Componentes

Todo corre en **un solo proceso Python** (uvicorn + FastAPI). No hay
microservicios: los «plugins» proxytrap y portdetector son servicios embebidos
que abren sus propios sockets en hilos; solo MimosaNPM es un agente externo.

- **Aplicación web** — `mimosa/web/app.py` (`create_app()`, ~3.800 líneas:
  aquí vive casi todo el cableado y los endpoints). Middlewares: sesión de
  cookie (`SessionMiddleware`), autenticación (`AuthMiddleware`) e id de
  petición (`RequestIdMiddleware`, cabecera `X-Request-ID`).
- **UI** — SPA SvelteKit en `mimosa-ui/` (adapter-static), servida por FastAPI
  desde `mimosa/web/static/ui/` con fallback a `index.html` (`spa_entry`). El
  build lo hace el Dockerfile (stage node); el directorio está gitignorado
  (ver [ui#2](knowledge/ui.md)). Decisión: [ADR-0001](DECISIONS/ADR-0001-ui-sveltekit.md).
  Rutas: dashboard, offenses, blocks, ips, rules, firewall, plugins, settings,
  telegram, users, whitelist, public-map. Datos en vivo por WebSocket
  `/ws/live` (push cada 5 s; exige sesión).
- **Core** — `mimosa/core/`: stores y servicios sobre la misma BD.
  - `offenses.py` (`OffenseStore`): registra ofensas, mantiene `ip_profiles`
    (geo/rDNS/clasificación vía `ip_classification/`), purga por retención.
  - `blocking.py` (`BlockManager`): altas/bajas de bloqueos, expiración,
    sincronización con el firewall, ajustes (duración por defecto, intervalo
    de sync, olvido de IPs inactivas).
  - `rules.py` (`OffenseRuleStore` + `RuleManager`): reglas persistentes y su
    evaluación (ver flujo más abajo).
  - `api.py`: `FirewallGateway`, la interfaz que implementan los clientes de
    firewall.
  - `domain/` y `repositories/`: inicio de separación por capas (dataclasses
    de dominio y repositorios de Telegram/bloqueos); el resto del core aún
    mezcla acceso a BD y lógica.
- **Plugins** (configuración persistida en la tabla `plugin_configs`,
  deshabilitados por defecto; `apply_config()` los arranca al crear la app y
  al guardar cambios desde la UI):
  - **proxytrap** (`proxytrap.py`): servidor HTTP trampa en un hilo
    (`MIMOSA_PROXYTRAP_PORT`; 6001 en producción). Cada petición que casa con
    sus políticas de dominio registra una ofensa.
  - **portdetector** (`portdetector.py`): abre listeners TCP/UDP en los
    puertos trampa configurados; cada conexión registra una ofensa. Los hits
    UDP **no** generan ofensa ni bloqueo por defecto porque el origen es
    falsificable ([ADR-0002](DECISIONS/ADR-0002-trampas-udp-sin-bloqueo.md)).
  - **MimosaNPM** (`mimosanpm.py`): el único agente **externo**; lee los logs
    de Nginx Proxy Manager y publica lotes de alertas en
    `POST /api/plugins/mimosanpm/ingest` autenticado con un secreto compartido
    (`X-Mimosa-Token` o `Bearer`).
  - Además, `POST /api/offenses` permite registrar ofensas a mano (rol admin).
- **Gateways de firewall** — `sense.py` (`OPNsenseClient`) y `pfrest.py`
  (`PFSenseRestClient`, API REST v2 de pfSense; ver
  [firewalls#1](knowledge/firewalls.md)). La configuración vive en la tabla
  `firewalls` (`FirewallConfigStore`, con migración desde el antiguo
  `data/firewalls.json` y siembra opcional por `INITIAL_FIREWALL_*`). Se usa
  el **primer firewall habilitado** como primario, con caché de gateway de
  5 minutos.
- **Opcionales**: bot de Telegram (`telegram_bot.py`, arranca si hay token y
  está habilitado), endpoints para Home Assistant (`/api/homeassistant/*`,
  token propio) y portal de desbloqueo: con `MIMOSA_UNBLOCK_SECRET` se activa
  `/api/public/unblock`, y con `MIMOSA_UNBLOCK_PORT` (6002 en producción)
  arranca además un servidor dedicado con el formulario en `/`.

## Flujo ofensa → regla → bloqueo → alias

```mermaid
flowchart LR
    subgraph fuentes [Fuentes de ofensas]
        PT[proxytrap<br/>HTTP trampa :6001]
        PD[portdetector<br/>puertos trampa]
        NPM[MimosaNPM externo<br/>POST /ingest]
        MAN[POST /api/offenses<br/>admin]
    end
    fuentes --> OS[OffenseStore.record<br/>tabla offenses + ip_profiles]
    OS --> RM[RuleManager.process_offense<br/>reglas de offense_rules]
    RM -->|primera regla que casa| BM[BlockManager.add<br/>tabla blocks]
    BM -->|si la IP no está exenta| GW[FirewallGateway.block_ip]
    GW --> AL[(alias mimosa_temporal_list<br/>en OPNsense/pfSense)]
    MANT[Bucle de mantenimiento<br/>cada 60 s] -->|purga expirados y sync| BM
    MANT -->|reconcilia| AL
```

En detalle (`RuleManager.process_offense`, `mimosa/core/rules.py`):

1. La fuente registra la ofensa (`OffenseStore.record`), que además crea o
   toca el perfil de la IP (`ip_profiles`).
2. Se purgan los bloqueos expirados. Si la IP ya tiene un bloqueo activo, se
   devuelve ese y no se evalúa nada más.
3. Se calculan los contadores de la IP: ofensas en la última hora, ofensas
   totales y bloqueos del último mes.
4. Se recorren las reglas habilitadas **en orden de prioridad**; casa la
   primera cuyo `plugin`/`event_id` (con comodines) y umbrales
   (`min_last_hour`, `min_total`, `min_blocks_total`) se cumplen.
5. La regla crea el bloqueo en BD (`blocks`) con su duración (`block_minutes`
   o la duración por defecto) y, si la IP no está en la whitelist, llama a
   `FirewallGateway.block_ip`, que añade la IP al alias
   `mimosa_temporal_list` del firewall.
6. El desbloqueo (expiración, manual o portal público) quita la IP de la BD y
   del alias.

Los aliases que Mimosa gestiona en el firewall (`sense.py`):
`mimosa_temporal_list` (bloqueos temporales), `mimosa_blacklist`,
`mimosa_whitelist`, `mimosa_host` (la IP de Mimosa, si `MIMOSA_IP` está
definida, para reglas NAT) y `mimosa_ports_tcp`/`mimosa_ports_udp` (puertos
trampa publicados para port-forward).

### Bucle de mantenimiento

Una tarea asyncio (`_block_maintenance_loop`, cada 60 s por defecto,
`MIMOSA_BLOCK_MAINTENANCE_INTERVAL_SECONDS`) ejecuta en un hilo:

- `purge_expired`: desactiva bloqueos vencidos y los quita del alias.
- `forget_inactive_ips`: olvida IPs sin actividad (ajustable; tiene un
  problema conocido, [operacion#4](knowledge/operacion.md)).
- **Purga diaria de ofensas** (desde 1.14.0): borra por lotes las ofensas más
  antiguas que `MIMOSA_OFFENSE_RETENTION_DAYS` (90 por defecto), **eximiendo a
  los atacantes habituales** — IPs con `MIMOSA_PURGE_EXEMPT_MIN_BLOCKS` (4) o
  más bloqueos acumulados —, como mucho una vez al día.
- `sync_with_firewall`: reconcilia la lista de bloqueos activos con el
  contenido real del alias (estado y latencia expuestos en `/metrics`).

## Modelo de datos

SQLite en `data/mimosa.db` por defecto (Postgres opcional vía
`MIMOSA_DB_BACKEND`/`MIMOSA_DATABASE_URL`; el esquema se crea igual para los
dos en `mimosa/core/storage.py:ensure_database`, con migraciones por
`ALTER TABLE` al arrancar). Tablas:

| Tabla | Qué guarda |
|---|---|
| `offenses` | Una fila por ofensa: `source_ip`, descripción, severidad, plugin, `event_id`, host/path/user_agent, puertos, timestamps. Es la tabla grande (ver [datos#1](knowledge/datos.md)). |
| `ip_profiles` | Perfil por IP: geo, whois, rDNS, clasificación (tipo, ISP, ASN, proxy/hosting) y contadores desnormalizados (`offenses_count`, `blocks_count`, `blocks_count_month`, first/last seen). |
| `blocks` | Historial de bloqueos: IP, motivo, origen (`rule:…`/manual), `expires_at`, `active`, sync con firewall, regla y ofensa que lo disparó. |
| `offense_rules` | Las reglas: plugin, `event_id`, umbrales, severidad, duración, `enabled`, prioridad. |
| `whitelist` | CIDRs exentos de bloqueo. |
| `firewalls` | Firewalls configurados (tipo, URL, credenciales, verify_ssl, apply_changes). |
| `plugin_configs` | Configuración serializada (JSON) de proxytrap, portdetector y mimosanpm. |
| `settings` | Ajustes clave-valor (duración por defecto, intervalos…). |
| `telegram_users`, `telegram_interactions` | Usuarios autorizados del bot y su actividad. |

Fuera de la BD: `data/users.json` (usuarios de la UI, hash
`pbkdf2_sha256`), `data/database.json` (elección de backend),
`data/proxytrap_stats.json` y `data/portdetector_stats.json` (contadores de
los plugins).

## API y autenticación

- **Sesión de cookie** (`/api/auth/login`), usuarios en `data/users.json` con
  roles `admin`/`viewer`. `AuthMiddleware` exige sesión en todo `/api/*`
  salvo: `/api/public/*` (mapa, feed y heatmap públicos, desbloqueo, versión),
  `/api/auth/*`, el ingest de MimosaNPM, `/healthz` y `/metrics`.
- `/api/homeassistant/*` acepta además un token de API propio
  (`X-Mimosa-Token`/`Bearer`).
- **Rate limiting (1.15.0)**: `FailureRateLimiter` en memoria
  (`mimosa/core/rate_limit.py`), ventana deslizante por IP para fallos de
  login y de token (incluye ingest y HA); al superar
  `MIMOSA_RATE_LIMIT_MAX_FAILURES` (5) en `…_WINDOW_SECONDS` (60) responde
  429 con `Retry-After` durante `…_PENALTY_SECONDS` (300). Los aciertos no
  cuentan.
- La IP de cliente solo se toma de cabeceras de proxy (`X-Forwarded-For`…)
  si la conexión llega de `MIMOSA_TRUSTED_PROXIES`; si no, manda la IP del
  socket ([seguridad#1](knowledge/seguridad.md)).

## Observabilidad (1.15.0)

- **`GET /healthz`** (público): comprueba la BD y la edad del último ciclo de
  mantenimiento; 503 si algo falla. Informa también del estado del último
  sync con el firewall y de los flags de plugins, sin exponer IPs ni
  configuración.
- **`GET /metrics`** (público): métricas Prometheus calculadas al scrape
  (`mimosa/web/metrics.py`, `MimosaCollector`): solo agregados — recuentos de
  ofensas/bloqueos, ofensas por plugin (incremental por `id`), edades y
  latencias. Dashboard de Grafana en `docs/grafana-dashboard-mimosa.json`.
- **Logs JSON opt-in**: con `MIMOSA_LOG_JSON=1` toda línea de log (incluido
  el access log de uvicorn) sale como JSON con id de petición; cada respuesta
  lleva `X-Request-ID`. Cómo y por qué se configura al importar:
  [operacion#5](knowledge/operacion.md) y
  [observabilidad#2](knowledge/observabilidad.md).

## Despliegue real

El detalle operativo vive en [knowledge/despliegue.md](knowledge/despliegue.md)
(léelo antes de tocar nada en caliente). Resumen:

- Imagen multi-stage (`Dockerfile`): node 20 compila la SPA y la copia a
  `mimosa/web/static/ui/`; runtime `python:3.11-slim` con uvicorn en
  `MIMOSA_PORT`.
- `docker-compose.yml`: un solo servicio `mimosa` con `network_mode: host`,
  `.env` y `./data` montados, `restart: unless-stopped` (el bloque de
  watchtower está comentado a día de hoy).
- En producción (este mismo checkout, VM `mimosa` de 1 GB): **web en 6000**,
  proxytrap en 6001, portal de desbloqueo en 6002, y **puertos trampa del
  portdetector en 8000/8080/3000/5000/8001** — conectarse a ellos genera
  ofensas y puede bloquearte. UI pública en https://mimosa.mksmad.org (Nginx
  Proxy Manager como proxy de confianza); firewall gestionado: pfSense en
  10.0.0.1.
