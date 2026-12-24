# Pasar los logs a formato estructurado

## Qué cambia
- Configuración central de logging (hoy no hay `basicConfig` propio: manda el formato de uvicorn) con un formateador JSON opt-in: con `MIMOSA_LOG_JSON=1` cada línea sale como JSON (timestamp, nivel, logger, mensaje y excepción si la hay).
- Un middleware genera un id de petición que acompaña a los logs de esa petición y vuelve en una cabecera de respuesta.
- Los access logs de uvicorn se alinean con el mismo formato.
- `env.example` y la documentación recogen la variable.

## Qué queda fuera
- Envío a un colector (Loki, ELK) y trazas distribuidas (OpenTelemetry).
- Reescribir los mensajes de log existentes.

## Decidido
- Opt-in por variable de entorno: en desarrollo se sigue leyendo texto plano.
