---
nombre: Firewalls
siguiente: 3
---

- #1 [aprendizaje] La API REST v2 de pfSense lee los parámetros de control (apply) del body, no de la query string
  - comprobado: 2026-12-23
  - enlaces: mimosa/core/pfrest.py:440
  Los «common control parameters» de pfsense-api v2 (apply, append, remove, placement, async) se pasan según el content-type de la petición: con body JSON van DENTRO del JSON, y la doc prohíbe mezclar («a request cannot use both a JSON body and URL query string parameters», pfrest.org/CONTENT_AND_ACCEPT_TYPES). Un `?apply=true` en un PATCH/POST con body JSON se ignora y el cambio queda «pendiente de aplicar» en el firewall. La query string solo vale para GET/DELETE (content-type urlencoded). El OpenAPI de PATCH /firewall/alias no declara query params: el id también va en el body. Existe POST /api/v2/firewall/apply para aplicar pendientes. Fuentes: pfrest.org/COMMON_CONTROL_PARAMETERS/ y pfrest.org/api-docs/openapi.json. Corregido en _update_alias y _ensure_alias_exists (rama operacion-1).

- #2 [aprendizaje] La protección de una IP tiene tres estados: un error al comprobarla no la bloquea ni la desbloquea
  - comprobado: 2026-12-24
  - enlaces: operacion#11, 0d717dc, mimosa/core/protection.py:1
  `BlockManager.protection_status(ip)` devuelve True (lista blanca, loopback, MIMOSA_IP o proxy de confianza: se registra la ofensa, no se bloquea, y el sync levanta los bloqueos `rule:*`), False (se bloquea normalmente) o None (falló la comprobación: el sync ni añade ni retira la IP del alias). No tratar None como protegida: levantaría bloqueos de atacantes reales. Los dominios de la lista blanca se resuelven con caché de 5 min. Por el NAT reflection, el tráfico interno hacia la IP pública llega a las trampas con la IP pública como origen.
