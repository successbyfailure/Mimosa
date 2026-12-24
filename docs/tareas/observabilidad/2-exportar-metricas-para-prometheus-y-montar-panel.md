# Exportar métricas para Prometheus y montar paneles

## Qué cambia
- Endpoint `GET /metrics` con `prometheus_client` (dependencia nueva): ofensas por plugin (contador), bloqueos activos (gauge), resultado y edad del último sync con el firewall, latencia del último check, tamaño de la BD.
- Público como /healthz (los scrapers no tienen sesión): solo agregados, nunca IPs ni configuración.
- Como entregable de paneles, un dashboard de Grafana en `docs/` (JSON) listo para importar; el Prometheus/Grafana en sí son infraestructura del usuario, fuera del repo.

## Qué queda fuera
- Desplegar Prometheus/Grafana y las alertas.
- Métricas por petición HTTP (histogramas de latencia web).

## Decidido
- Aprobada por el usuario el 24-12-2026.
- Sin instrumentar el código por dentro: las métricas salen de los stores y del estado del gestor de bloqueos, igual que el punto de salud (#1).
