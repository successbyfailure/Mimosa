# Documentar cómo está montado el sistema hoy

## Qué cambia
- `docs/ARQUITECTURA.md` describe el sistema como es hoy, no el objetivo del plan de capas: componentes (core, web/app.py, SPA SvelteKit, BD SQLite, plugins proxytrap/portdetector/MimosaNPM, gateways OPNsense/pfrest), el flujo ofensa → regla → bloqueo → alias del firewall, el modelo de datos (tablas principales) y el despliegue real (contenedor, web en 6000, puertos trampa).
- `docs/README.md` (mapa) lo enlaza, y se retira la referencia a una arquitectura que no existe.

## Qué queda fuera
- La reorganización por capas en sí (plan #2): este documento refleja lo que hay y se actualizará al cerrar cada fase.
- Documentar los plugins externos por dentro.

## Decidido
- Aprobada por el usuario el 24-12-2026.
- Se documenta el estado actual aunque el plan #2 lo vaya a mover: quien entra hoy necesita el mapa de hoy.
