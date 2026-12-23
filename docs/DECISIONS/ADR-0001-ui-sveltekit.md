# ADR-0001: La interfaz se reescribe como SPA en SvelteKit servida por FastAPI

**Status**: aceptada (implementada)
**Date**: 2026-12-23 (la decisión es anterior; aquí se documenta al migrar a Fulcrum)

## Contexto

La UI original eran plantillas Jinja2 con CSS/JS inline (~4.200 líneas de HTML,
3.238 solo en admin.html), sin componentes reutilizables y difícil de mantener
o de compartir con integraciones como Home Assistant. El acceso habitual es
desde móvil, así que el tamaño del bundle importa.

## Decisión

Reescribir la interfaz como SPA en **SvelteKit + TypeScript** (`mimosa-ui/`),
cuyo build se sirve desde FastAPI (`mimosa/web/static/ui/` con un catch-all
`spa_entry`). Chart.js y Leaflet se mantienen.

## Alternativas consideradas

- **Seguir con Jinja2**: sin build extra, pero el mantenimiento ya era el
  problema (código duplicado, sin componentes).
- **React**: ecosistema mayor, pero bundle ~40 KB frente a ~3 KB de Svelte,
  peor para acceso móvil, y JSX añade fricción.

## Consecuencias

- Backend y frontend quedan separados: la API es la frontera; los cambios de
  UI se hacen en `mimosa-ui/` y exigen `npm run build`.
- Las plantillas Jinja y los estáticos antiguos quedaron como código muerto;
  retirarlos es la tarea ui#1.
- El despliegue necesita el build incluido en la imagen (multi-stage).
