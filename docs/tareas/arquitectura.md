---
nombre: Arquitectura del código
objetivo: Decidir qué hacer con la reorganización a capas que quedó a medias y documentar cómo está montado hoy
prioridad: P3
estado: activa
creada: 2026-12-23
siguiente: 4
---

- [ ] #1 ¿Seguimos con la reorganización interna del código o la descartamos?
  - tipo: pregunta
  - porque: El plan de migración a capas quedó a medias hace meses (las carpetas nuevas están casi vacías) y mantener dos estructuras confunde
  - opciones: Descartarla (recomendada) — se retiran el plan y las carpetas vacías; el código actual funciona y nadie la avanza desde hace meses | Retomarla por fases — se convierte en un plan con tareas propias | Aplazarla — el plan se queda tal cual y se revisa más adelante
  - ref: MIGRATION_PLAN.md
  - actualizada: 2026-12-23
- [ ] #2 Completar la reorganización del código por capas
  - estado: borrador
  - porque: Solo tiene sentido si se decide retomar el plan; hoy las capas nuevas están casi vacías
  - espera: #1
  - ref: MIGRATION_PLAN.md
  - actualizada: 2026-12-23
- [ ] #3 Documentar cómo está montado el sistema hoy
  - estado: borrador
  - porque: El mapa de documentación espera una arquitectura que no existe y quien llega nuevo empieza a ciegas
  - zona: docs/ARQUITECTURA.md
  - actualizada: 2026-12-23
