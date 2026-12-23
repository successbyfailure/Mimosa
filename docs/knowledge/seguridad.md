---
nombre: Seguridad
siguiente: 4
---

- #1 [aprendizaje] Las cabeceras de proxy solo se aceptan del proxy de confianza (MIMOSA_TRUSTED_PROXIES); desde cualquier otro peer manda la IP del socket
  - comprobado: 2026-12-23
  - enlaces: mimosa/core/client_ip.py
  En julio de 2026 se podía falsear la IP atacante inyectando `X-Forwarded-For`; aquel arreglo solo validó formato y orden de saltos, así que quien alcanzara los puertos 6000/6001/6002 sin pasar por NPM seguía pudiendo suplantar la IP (revisión dic-2026). Ahora `resolve_client_ip()` (mimosa/core/client_ip.py) solo consulta las cabeceras si `peer_ip` (la IP del peer del socket) está en `MIMOSA_TRUSTED_PROXIES` (IPs/CIDRs separados por comas; por defecto `127.0.0.1,::1`); si no, la identidad es la IP del socket. Si añades un endpoint que necesite la IP del cliente, usa esa función pasándole `peer_ip` — nunca leas `X-Forwarded-For` a pelo. En producción la variable debe apuntar a la IP desde la que NPM conecta con Mimosa.

- #2 [decision] Las trampas UDP no generan ofensa ni bloqueo por defecto: el origen de un datagrama es falsificable
  - comprobado: 2026-12-23
  - enlaces: docs/DECISIONS/ADR-0002-trampas-udp-sin-bloqueo.md, mimosa/core/portdetector.py
  UDP no tiene handshake: un datagrama con origen falsificado a una trampa (53/123 en producción) bloquearía a un tercero. Los hits UDP solo cuentan estadística y log; el bloqueo exige activar `udp_blocking` en el portdetector (y un umbral de N datagramas no sirve: falsificar N cuesta lo mismo que 1). Ver ADR-0002.

- #3 [aprendizaje] Las cabeceras de proxy solo valen si se valida el peer del socket
  - comprobado: 2026-12-23
  - enlaces: seguridad#5, 686bf2e
  El arreglo de jul-2026 validaba formato y orden de saltos pero no procedencia: cualquiera que alcanzara 6000/6001/6002 suplantaba la IP. Desde 1.13.0, resolve_client_ip() recibe peer_ip y solo usa X-Real-IP/X-Forwarded-For si el peer está en MIMOSA_TRUSTED_PROXIES (IPs/CIDRs; default 127.0.0.1,::1). Al desplegar hay que configurar ahí la IP real de NPM o todo el tráfico web se atribuirá a NPM.
