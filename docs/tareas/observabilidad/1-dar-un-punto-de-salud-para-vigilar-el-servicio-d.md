# Punto de salud para vigilar el servicio desde fuera

## Qué cambia
- Nuevo `GET /healthz` público (añadido a `_is_public_api` en `mimosa/web/app.py`), pensado para un monitor externo (curl, Uptime Kuma): barato y sin tocar el firewall en caliente.
- Devuelve 200 con estado por componente: BD (un `SELECT 1`), hilo de mantenimiento vivo y edad del último sync con el firewall, y plugins activos; 503 si la BD falla o el mantenimiento lleva demasiado sin correr.
- No expone datos sensibles (ni IPs, ni nombres, ni configuración): solo estados y edades.

## Qué queda fuera
- `/api/dashboard/health` se queda como está (autenticado, consulta el firewall en vivo para la UI).
- Métricas Prometheus y alertas (es el borrador observabilidad#2).

## Decidido
- No llamar al firewall en cada petición del monitor: se informa con el estado del último sync para no castigar al pfSense.
