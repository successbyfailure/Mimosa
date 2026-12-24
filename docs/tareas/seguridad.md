---
nombre: Seguridad de la aplicación
objetivo: Completar el endurecimiento pendiente: frenar la fuerza bruta y cerrar los flecos de la documentación de seguridad
prioridad: P1
estado: activa
creada: 2026-12-23
siguiente: 9
---

- [x] #1 Limitar la frecuencia de peticiones para frenar la fuerza bruta
  - complejidad: media
  - porque: El login y la API aceptan intentos ilimitados; era lo que quedaba vivo de la fase 1 del roadmap junto al HTTPS
  - comprobar: Test: tras 5 intentos fallidos de login desde la misma IP responde 429 y, pasada la ventana, vuelve a aceptar; un login correcto no se ve afectado; suite entera en verde
  - zona: mimosa/web/app.py, mimosa/web/auth.py, tests
  - nota: Integrada en main como 1e8bdaa (cherry-pick de 47935d1). Verificado por el agente del proyecto: tests/test_rate_limit.py 8 passed ejecutados de primera mano en el worktree; el coder demostró fail-before (el test del 429 no pasa con el app.py de main) y suite entera 78 passed, 3 skipped. Limitador en memoria por IP: 5 fallos/60 s → 429 con Retry-After, castigo 300 s, configurable (MIMOSA_RATE_LIMIT_*), login y endpoints por token. Se despliega con la 1.15.0 en esta ronda.
  - ref: PROXIMOS_PASOS.md
  - por: fulcrum:71d9a6d1-eded-4ad1-a694-5e007b3075a5
  - hecho: 2026-12-24 · 1e8bdaa
  - actualizada: 2026-12-24
- [x] #2 Forzar HTTPS y cabeceras de seguridad desde la propia aplicación
  - estado: descartada
  - porque: La UI pública ya va por HTTPS en el proxy; esto protegería también a quien la exponga sin proxy (HSTS, redirección, cabeceras)
  - zona: mimosa/web
  - nota: Descartada por el usuario el 24-12-2026: la UI pública ya va por HTTPS detrás del proxy y no se prevé exponerla sin él.
  - ref: PROXIMOS_PASOS.md
  - actualizada: 2026-12-24
- [x] #3 Reponer o retirar la auditoría de seguridad que la documentación promete
  - complejidad: baja
  - porque: La guía de contribución y el índice de documentación enlazan una auditoría que ya no está en el repo
  - comprobar: grep de SECURITY_REVIEW en el repo no devuelve referencias rotas; AGENTS.md y DOCUMENTATION.md quedan coherentes y sus enlaces resuelven
  - zona: AGENTS.md, DOCUMENTATION.md
  - nota: Integrada en main como 58cbc88. Verificado de primera mano: grep -rn SECURITY_REVIEW fuera de .git/.worktrees/docs/tareas devuelve vacío. Eran 9 referencias (AGENTS.md, README.md ×2, DOCUMENTATION.md ×5, scripts/README.md); ahora remiten a docs/knowledge/seguridad.md. Solo cambia .md, sin suite.
  - por: fulcrum:53cb0578-d38f-4380-9b79-9ffaa1abd8c7
  - hecho: 2026-12-24 · 58cbc88
  - actualizada: 2026-12-24

## #4 Arreglos graves de la revisión Fable (dic-2026)
- porque: La revisión encontró 4 graves que permiten volver Mimosa contra su dueño (bloqueo de terceros por spoofing) y regalan las llaves del pfSense a cualquier usuario.

- [x] #5 Las cabeceras de proxy solo se aceptan del proxy de confianza
  - complejidad: media
  - porque: Hoy cualquiera que alcance los puertos 6000/6001/6002 suplanta la IP y hace bloquear a terceros.
  - comprobar: Test: X-Real-IP desde peer no confiable se ignora; desde proxy de confianza se respeta.
  - zona: mimosa/core/client_ip.py, mimosa/core/proxytrap.py, mimosa/web/app.py
  - nota: Verificado por mí: suite entera en el worktree con el venv del proyecto → 53 passed, 3 skipped. resolve_client_ip() exige peer en MIMOSA_TRUSTED_PROXIES (default localhost). PENDIENTE para el despliegue: poner en .env la IP desde la que NPM conecta.
  - hecho: 2026-12-23 · 686bf2e
  - actualizada: 2026-12-23
- [x] #6 Las trampas UDP dejan de bloquear por datagramas falsificables
  - complejidad: media
  - porque: Un solo datagrama UDP con origen falso (trampas 53/123 activas) bloquea a la IP suplantada.
  - comprobar: Test: hit UDP registra estadística pero no genera ofensa/bloqueo por defecto.
  - zona: mimosa/core/portdetector.py
  - nota: Verificado por mí: suite en verde (53 passed, 3 skipped). Hit UDP solo cuenta estadística y log por defecto; opt-in global udp_blocking. ADR-0002 explica por qué un umbral N no basta (falsificar N datagramas cuesta lo mismo que 1).
  - hecho: 2026-12-23 · 686bf2e
  - actualizada: 2026-12-23
- [x] #7 El API deja de exponer credenciales del firewall y secretos de plugins
  - complejidad: media
  - porque: GET /api/firewalls entrega api_key/api_secret del pfSense a cualquier usuario logueado; /api/plugins filtra el shared_secret de MimosaNPM.
  - comprobar: Test: las respuestas del API no contienen secretos, enmascarados como el token de HA.
  - zona: mimosa/web/app.py, mimosa/web/config.py
  - nota: Verificado por mí: suite en verde. GET/POST/PUT /api/firewalls y /api/plugins enmascaran secretos; el backend conserva el valor guardado al recibir la máscara (la UI sigue funcionando sin cambios, incluido «Probar»). Token de ingest con compare_digest.
  - hecho: 2026-12-23 · 686bf2e
  - actualizada: 2026-12-23
- [x] #8 Los endpoints que mutan estado exigen rol admin
  - complejidad: media
  - porque: Un usuario viewer puede hoy tocar reglas del pfSense real, blacklist, bloqueos y settings.
  - comprobar: Test: viewer recibe 403 en endpoints mutadores; admin sigue funcionando.
  - zona: mimosa/web/app.py
  - nota: Verificado por mí: suite en verde, con test_admin_required.py cubriendo viewer→403. 30 endpoints mutadores con _require_admin (lista en el detalle del commit). Quedan fuera a propósito los de Home Assistant (autenticación propia por token) y dos GET que sincronizan al visualizar (señalados como residuo).
  - hecho: 2026-12-23 · 686bf2e
  - actualizada: 2026-12-23
