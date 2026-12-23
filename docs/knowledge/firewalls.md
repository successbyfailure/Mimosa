---
nombre: Firewalls
siguiente: 2
---

- #1 [aprendizaje] La API REST v2 de pfSense lee los parámetros de control (apply) del body, no de la query string
  - comprobado: 2026-12-23
  - enlaces: mimosa/core/pfrest.py:440
  Los «common control parameters» de pfsense-api v2 (apply, append, remove, placement, async) se pasan según el content-type de la petición: con body JSON van DENTRO del JSON, y la doc prohíbe mezclar («a request cannot use both a JSON body and URL query string parameters», pfrest.org/CONTENT_AND_ACCEPT_TYPES). Un `?apply=true` en un PATCH/POST con body JSON se ignora y el cambio queda «pendiente de aplicar» en el firewall. La query string solo vale para GET/DELETE (content-type urlencoded). El OpenAPI de PATCH /firewall/alias no declara query params: el id también va en el body. Existe POST /api/v2/firewall/apply para aplicar pendientes. Fuentes: pfrest.org/COMMON_CONTROL_PARAMETERS/ y pfrest.org/api-docs/openapi.json. Corregido en _update_alias y _ensure_alias_exists (rama operacion-1).
