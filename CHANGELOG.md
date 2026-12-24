# Changelog

## 1.15.2
- **Bloqueos**: una IP propia o en lista blanca nunca se bloquea; la ofensa queda registrada y se avisa en el log (como mucho cada 10 min por IP). Las entradas de dominio de la lista blanca se resuelven a sus IPs (caché de 5 min) y quedan protegidas también loopback, `MIMOSA_IP` y los proxies de `MIMOSA_TRUSTED_PROXIES`.
- **Bloqueos**: la sincronización levanta los bloqueos automáticos que ya existan sobre IPs protegidas; si la comprobación falla, ni añade ni retira la IP del firewall.
- **API**: añadir una IP protegida a la blacklist del firewall devuelve 400.

## 1.15.1
- **Arquitectura**: la persistencia de `BlockManager` y `OffenseStore` pasa a `BlockRepository` y `OffenseRepository` (`mimosa/core/repositories/`), con tests propios y sin cambios de comportamiento ni de esquema. Queda pendiente `OffenseRuleStore`.

## 1.15.0
- **Seguridad**: limitador de intentos fallidos por IP en el login y en los endpoints por token (MimosaNPM, Home Assistant): 429 con `Retry-After` tras 5 fallos en 60 s, castigo de 300 s (`MIMOSA_RATE_LIMIT_MAX_FAILURES`/`_WINDOW_SECONDS`/`_PENALTY_SECONDS`).
- **Observabilidad**: nuevo `GET /healthz` público para monitores externos (BD, mantenimiento, edad del último sync, plugins; 503 si la BD falla o el mantenimiento se para), sin tocar el firewall en caliente.
- **Observabilidad**: nuevo `GET /metrics` en formato Prometheus (ofensas por plugin, bloqueos activos, estado/edad/latencia del sync, tamaño de la BD) con dashboard de Grafana listo para importar en `docs/grafana-dashboard-mimosa.json`. Dependencia nueva: `prometheus-client`.
- **Observabilidad**: logs JSON opt-in con `MIMOSA_LOG_JSON=1` (timestamp, nivel, logger, mensaje, excepción) e id de petición propagado y devuelto en `X-Request-ID`; sin la variable, el formato de siempre.
- **UI**: retiradas las plantillas Jinja de la interfaz antigua (4.700 líneas muertas) y la dependencia `jinja2`; solo se sirve la SPA.
- **Docs**: retiradas las referencias al inexistente SECURITY_REVIEW.md; el estado de seguridad vive en `docs/knowledge/seguridad.md`.

## 1.14.0
- **Operación**: purga diaria automática de ofensas más antiguas que la retención (`MIMOSA_OFFENSE_RETENTION_DAYS`, 90 días por defecto), por lotes y fuera de la ruta web. Las IPs con `MIMOSA_PURGE_EXEMPT_MIN_BLOCKS` o más bloqueos acumulados (4 por defecto, como la regla «Sospechosos habituales») quedan exentas: los atacantes habituales no se purgan.
- **Bloqueos**: las lecturas de bloqueos e historial toman el lock (instantáneas); la sincronización con el firewall ya no aborta con «dictionary changed size during iteration», causa probable de la deriva BD↔alias.

## 1.13.1
- **Bloqueos**: al reiniciar ya no se recargan como activos bloqueos caducados o duplicados, y la limpieza persiste `removed_at` correcto por entrada.
- **pfSense**: `apply` viaja en el body JSON del alias (la API v2 no admite query params con body JSON); el cambio ya no queda «pendiente de aplicar».
- **Robustez**: un `database is locked` durante la limpieza de arranque ya no impide arrancar la app.

## 1.13.0
- **Seguridad**: las cabeceras de proxy (`X-Real-IP`/`X-Forwarded-For`) solo se aceptan de los proxies en `MIMOSA_TRUSTED_PROXIES` (por defecto localhost); del resto se usa la IP del socket.
- **Seguridad**: las trampas UDP del portdetector ya no generan ofensas ni bloqueos por defecto (origen falsificable); opt-in con `udp_blocking`.
- **Seguridad**: el API enmascara `api_key`/`api_secret` de los firewalls y el `shared_secret` de MimosaNPM; el backend conserva el valor guardado al recibir la máscara.
- **Seguridad**: los endpoints que mutan estado (firewalls, reglas, blacklist, bloqueos, settings, whitelist…) exigen rol admin; el token de ingest se compara en tiempo constante.
- **Fix**: `ensure_database` ya no referencia la tabla `blocks` antes de crearla en una BD nueva.

## 1.3.46
- **pfSense**: flush selectivo de estados al bloquear IPs y soporte flush global.

## 1.3.46
- **pfSense**: flush selectivo de estados al bloquear IPs.
- **OPNsense**: flush selectivo de estados al bloquear IPs.

## 1.3.45
- **OPNsense**: flush selectivo de estados al bloquear IPs.

## 1.3.44
- **Dashboard**: nuevas vistas de riesgo, actividad en vivo, health y eficacia.

## 1.3.43
- **IP inspector**: distribución de ofensas por tipo en lugar de plugin.

## 1.3.42
- **MimosaNPM**: eventos completos con endpoint dedicado y auto refresco menos intrusivo.
- **UI**: mejora de contraste en opciones de desplegables.
- **IP inspector**: contador de bloqueos muestra históricos.
- **OPNsense**: normaliza whitelist a CIDR al migrar alias.

## 1.3.41
- **MimosaNPM**: corrección de comodines en el coloreado de eventos.

## 1.3.40
- **MimosaNPM**: colores en eventos según ignore list y severidad.

## 1.3.39
- **MimosaNPM**: lista de eventos recibidos con atajo para crear reglas.

## 1.3.38
- **MimosaNPM**: guardado automático de reglas e ignore list.

## 1.3.37
- **OPNsense**: migración segura de whitelist a alias network.

## 1.3.36
- **OPNsense**: whitelist usa alias de tipo network para soportar CIDR.

## 1.3.35
- **MimosaNPM**: editor de reglas/ignore list sin recargar la página y sin severidades por tipo.
- **ProxyTrap**: ajustes de layout para aprovechar el ancho.
- **Firewall**: carga automática de estados al seleccionar firewall.

## 1.3.34
- **MimosaNPM**: reglas de severidad/ignore list por host/path/status y defaults por tipo de alerta.

## 1.3.33
- **Dashboard**: deduplica países en ranking de bloqueos.

## 1.3.32
- **Dashboard**: mapa y ranking de bloqueos por rango temporal (actual, 24h, semana, mes, total).

## 1.3.31
- **UI**: evita contenido mixto en cargas de Chart.js detrás de proxy HTTPS.

## 1.3.30
- **OPNsense**: whitelist acepta FQDN resolviendo a IPs antes de sincronizar.

## 1.3.29
- **OPNsense**: normaliza entradas /32 en whitelist para evitar errores al añadir.

## 1.3.28
- **OPNsense**: fija la carga de alias de whitelist para evitar error en `/api/firewalls/{id}/aliases`.

## 1.3.27
- **UI**: banderas de país en inspector de IPs y ranking de bloqueos en mapa.

## 1.3.26
- **UI**: ordenación en el inspector de IPs por columna.

## 1.3.25
- **UI**: pestañas separadas por plugin en la sección Plugins.

## 1.3.24
- **Firewall**: bloqueo manual solo sincroniza alias, no activa reglas automáticamente.

## 1.3.23
- **Firewall**: al bloquear manualmente activa la regla temporal si estaba deshabilitada.

## 1.3.22
- **pfSense**: no fuerza el estado enabled al sincronizar reglas (respeta toggles).

## 1.3.21
- **pfSense**: aplica cambios al activar/desactivar o borrar reglas.

## 1.3.20
- **Firewall**: sincroniza whitelist eliminando entradas que no existan en Mimosa.

## 1.3.19
- **pfSense**: el alias de whitelist cambia a host o network según el tipo de entrada.

## 1.3.18
- **pfSense**: whitelist usa alias de host y permite FQDN/rangos sin resolver.

## 1.3.17
- **pfSense**: whitelist usa alias de red y resuelve hostnames antes de sincronizar.

## 1.3.16
- **Firewall**: sincroniza whitelist con los firewalls al añadir/eliminar entradas.

## 1.3.15
- **pfSense**: recrea port forwards cuando faltan reglas asociadas.

## 1.3.14
- **pfSense**: recrea reglas asociadas si faltan tras limpiar NAT.

## 1.3.13
- **pfSense**: fuerza actualización de NAT para recrear reglas asociadas.

## 1.3.12
- **pfSense**: regenera reglas asociadas a NAT cuando apuntan a alias antiguo.

## 1.3.11
- **Firewall**: alias `mimosa_host` sustituye a `mimosa_ip` para NAT.

## 1.3.10
- **pfSense**: NAT de Mimosa usa el alias `mimosa_host` como destino.

## 1.3.9
- **pfSense**: aplica cambios cuando se crean/actualizan reglas o NAT.

## 1.3.8
- **pfSense**: no sobrescribe `associated_rule_id` al actualizar port forwards.

## 1.3.7
- **pfSense**: preserva la regla asociada en NAT de Mimosa al actualizar.

## 1.3.6
- **pfSense**: NAT de Mimosa apunta al valor de `MIMOSA_IP` para evitar ambigüedad de alias.

## 1.3.5
- **pfSense**: NAT y regla asociada para publicar puertos Mimosa hacia `mimosa_host`.

## 1.3.4
- **pfSense**: creación automática de reglas Mimosa vía pfrest (whitelist/temporal/blacklist).

## 1.3.3
- **pfSense**: listado, detalle, toggle y borrado de reglas vía pfrest.

## 1.3.2
- **OPNsense**: reglas de bloqueo creadas por defecto en estado desactivado.
- **pfSense**: ajuste de PATCH en aliases para incluir `id` en payload (requisito pfrest).

## 1.3.1
- **Dashboard**: nueva pestaña de mapa de calor y refresco automático de secciones con datos.
- **API**: nuevo endpoint `/api/offenses/heatmap` para puntos agregados.
- **GeoIP**: soporte opcional para geolocalización de IPs via `MIMOSA_GEOIP_*`.
- **GeoIP**: se elimina el proxy local, se consulta `ip-api.com` directamente cuando se habilita.
- **Mapa**: base cartográfica con puntos de calor y valores numéricos.
- **pfSense**: soporte inicial con pfrest (alias y bloqueos básicos) con detección de ruta API.
- **Firewall**: alias `mimosa_host` opcional a partir de `MIMOSA_IP`.

## 1.1.6
- **Dashboard/Ofensas**: corrección de timestamps con zona horaria explícita y coloreado por reglas de escalado.
- **Reglas de escalado**: edición desde UI, comodines `*` y `?` para coincidencias.
- **OPNsense**: actualización de reglas preserva valores válidos y evita errores de validación.
- **Limpieza**: retirada de plugin dummy, scripts y documentación actualizados.

## 1.1.0
- **Gestión de Reglas de Firewall**: Nueva interfaz web para visualizar y controlar reglas de bloqueo en OPNsense
  - Pestaña Firewall ahora incluye sección "Reglas de Firewall" con tabla de reglas gestionadas por Mimosa
  - Toggles interactivos para activar/desactivar reglas sin acceder a OPNsense
  - API REST completa para gestión de reglas: listado, consulta individual, toggle y eliminación
  - Cuatro nuevos métodos en FirewallGateway: `list_firewall_rules()`, `get_firewall_rule()`, `toggle_firewall_rule()`, `delete_firewall_rule()`
  - Creación automática de 3 reglas en OPNsense con orden de evaluación correcto:
    1. **Whitelist** (sequence 1, action PASS) - permite IPs del alias `mimosa_whitelist` - evaluada primero
    2. **Temporal blocks** (action BLOCK) - bloquea IPs del alias `mimosa_temporal_list`
    3. **Permanent blacklist** (action BLOCK) - bloquea IPs del alias `mimosa_blacklist`
  - Visualización de estado, interfaz, acción, origen y tipo de cada regla
- **Scripts de Diagnóstico**:
  - `diagnose_opnsense.py` - Prueba completa de todas las funciones de OPNsense (7 pruebas)
  - `verify_firewall_rules.py` - Verificación de reglas de firewall creadas por Mimosa
  - Documentación completa en `scripts/README.md`
- **Mejoras de Seguridad**:
  - `.gitignore` y `.dockerignore` mejorados para proteger archivos sensibles
  - Exclusión de credenciales, claves y datos de producción
- **Correcciones**:
  - Alias de puertos ahora funciona correctamente usando `/api/firewall/alias/setItem` con formato de líneas
  - Listado de reglas usa `/api/firewall/filter/get` en lugar de `searchRule`
  - Toggle de reglas usa `/api/firewall/filter/toggleRule` para cambios de estado confiables

## 1.0.0
- Se elimina el soporte de firewalls distinto de OPNsense (pfSense, Dummy, SSH iptables).
- La UI y los tests se ajustan a la nueva única integración.

## 0.7.0
- Alias fijo `mimosa_temporal_list` para bloqueos temporales y `mimosa_blacklist` para bloqueos permanentes; se eliminan campos configurables de alias.
- UI de administración muestra y gestiona la blacklist desde la pestaña Whitelist; aliases de puertos permanecen visibles.
- Clientes pfSense/OPNsense crean ambos alias y soportan operaciones sobre blacklist; Dummy/SSH adaptados.
- Tests de firewall rehacen el flujo solicitado de alias y cobertura de endpoints locales; httpx fijado a <0.28 para estabilidad de tests.
