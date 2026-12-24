---
nombre: Seguridad de la aplicación
objetivo: Completar el endurecimiento pendiente: frenar la fuerza bruta y cerrar los flecos de la documentación de seguridad
prioridad: P1
estado: activa
creada: 2026-12-23
siguiente: 9
---

- [ ] #1 Limitar la frecuencia de peticiones para frenar la fuerza bruta
  - estado: lista
  - complejidad: media
  - porque: El login y la API aceptan intentos ilimitados; era lo que quedaba vivo de la fase 1 del roadmap junto al HTTPS
  - comprobar: Test: tras 5 intentos fallidos de login desde la misma IP responde 429 y, pasada la ventana, vuelve a aceptar; un login correcto no se ve afectado; suite entera en verde
  - zona: mimosa/web/app.py, mimosa/web/auth.py, tests
  - ref: PROXIMOS_PASOS.md
  - actualizada: 2026-12-24
- [x] #2 Forzar HTTPS y cabeceras de seguridad desde la propia aplicación
  - estado: descartada
  - porque: La UI pública ya va por HTTPS en el proxy; esto protegería también a quien la exponga sin proxy (HSTS, redirección, cabeceras)
  - zona: mimosa/web
  - nota: Descartada por el usuario el 24-12-2026: la UI pública ya va por HTTPS detrás del proxy y no se prevé exponerla sin él.
  - ref: PROXIMOS_PASOS.md
  - actualizada: 2026-12-24
- [ ] #3 Reponer o retirar la auditoría de seguridad que la documentación promete
  - estado: lista
  - complejidad: baja
  - porque: La guía de contribución y el índice de documentación enlazan una auditoría que ya no está en el repo
  - comprobar: grep de SECURITY_REVIEW en el repo no devuelve referencias rotas; AGENTS.md y DOCUMENTATION.md quedan coherentes y sus enlaces resuelven
  - zona: AGENTS.md, DOCUMENTATION.md
  - nota: Verificado el 24-12-2026: SECURITY_REVIEW.md no existe; lo citan AGENTS.md:61 y DOCUMENTATION.md (6 referencias). Decidido al preparar la ficha: retirar las referencias; el estado real de seguridad vive en docs/knowledge/seguridad.md y la línea de tareas de seguridad. Si se quiere una auditoría nueva, es otra tarea.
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
