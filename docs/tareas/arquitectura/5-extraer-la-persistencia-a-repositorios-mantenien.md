# Extraer la persistencia a repositorios manteniendo el comportamiento actual

## Qué cambia
- Fase 2 de MIGRATION_PLAN.md: la lógica de SQL/persistencia de `BlockManager`, `OffenseStore` y `OffenseRuleStore` se mueve a `mimosa/core/repositories/` (BlockRepository, OffenseRepository, RuleRepository); las clases actuales conservan su API pública y delegan por dentro.
- Los repositorios reciben la ruta/conexión de BD y no conocen la web ni los gateways.
- Tests propios por repositorio (BD temporal) además de la suite existente, que debe pasar sin tocar.

## Qué queda fuera
- Las fases siguientes del plan: servicios (#6), API versionada (#7), integraciones (#8) y retirada del legacy (#9).
- Cambiar esquemas de BD o comportamiento observable.

## Decidido
- El usuario decidió retomar la migración por fases (pregunta arquitectura#1, 24-12-2026).
- Espera a operacion#3 y operacion#5 porque tocan los mismos ficheros (blocking/offenses/storage) con prioridad P0: primero lo urgente, luego la reorganización.
