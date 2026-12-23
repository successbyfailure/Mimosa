# ADR-0002: Las trampas UDP no bloquean por defecto

**Status**: aceptada (implementada)
**Date**: 2026-12-23
**Línea**: seguridad

## Contexto

El portdetector abre trampas TCP y UDP y registra una ofensa por cada
conexión, bloqueando la IP de origen según las reglas. En TCP el handshake
garantiza que el origen es real. En UDP no hay handshake: el campo de origen
de un datagrama es escribible por el emisor, así que cualquiera puede enviar
un datagrama a una trampa UDP (en producción, 53 y 123) con la IP de un
tercero y conseguir que Mimosa bloquee a ese tercero (denegación de servicio
contra víctimas arbitrarias, incluido el propio gateway o DNS de la red).

## Decisión

Por defecto, los hits en trampas UDP **solo registran estadística y log**: no
generan ofensa ni bloqueo. El bloqueo por UDP queda detrás de una opción
explícita (`udp_blocking`, global del plugin, por defecto `false`), para quien
asuma el riesgo en redes donde el spoofing entrante esté filtrado (BCP 38 /
`antispoof` en el perímetro).

## Alternativas

- **Umbral de N datagramas antes de bloquear**: no mitiga nada; falsificar N
  datagramas cuesta exactamente lo mismo que falsificar 1 (es un bucle en el
  emisor, sin estado ni respuesta que necesitar). Solo añadiría una falsa
  sensación de protección.
- **Challenge/handshake a nivel de aplicación** (responder y exigir segunda
  petición): el que falsifica no ve la respuesta, pero las trampas son
  deliberadamente mudas y esto convertiría a Mimosa en un amplificador UDP.
- **Quitar las trampas UDP**: se pierde la telemetría (los escaneos UDP
  reales se siguen viendo en estadísticas y log, que sí se conservan).

## Consecuencias

- Un escaneo UDP real ya no provoca bloqueo automático salvo que se active
  `udp_blocking`; sigue visible en `portdetector_stats` y en el log.
- Las trampas UDP de producción (53/123) dejan de ser un vector para bloquear
  IPs de terceros mediante datagramas falsificados.
- La opción se expone en `PUT /api/plugins/portdetector` (`udp_blocking`).
