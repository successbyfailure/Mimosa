# Decisiones (ADR)

Qué se decidió y entre qué opciones. Un diseño nuevo empieza como ADR en estado `propuesta` y pasa a `aceptado` (o `rechazado`, con por qué). Este índice lo genera `python3 .fulcrum/bin/knowledge mapa`: no lo edites a mano.

Cabecera de cada ADR: `# ADR-NNNN: Título`, `**Status**:`, `**Date**:` y, si es de una línea de trabajo, `**Línea**:`. Secciones: Contexto, Decisión, Alternativas, Consecuencias, Fases.

| Nº | Decisión | Estado | Fecha |
|---|---|---|---|
| 0001 | [La interfaz se reescribe como SPA en SvelteKit servida por FastAPI](ADR-0001-ui-sveltekit.md) | aceptado | 2026-12-23 |
| 0002 | [Las trampas UDP no bloquean por defecto](ADR-0002-trampas-udp-sin-bloqueo.md) | aceptado | 2026-12-23 |
