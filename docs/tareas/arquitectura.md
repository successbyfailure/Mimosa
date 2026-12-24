---
nombre: Arquitectura del código
objetivo: Decidir qué hacer con la reorganización a capas que quedó a medias y documentar cómo está montado hoy
prioridad: P3
estado: activa
creada: 2026-12-23
siguiente: 10
---

- [x] #1 ¿Seguimos con la reorganización interna del código o la descartamos?
  - tipo: pregunta
  - porque: El plan de migración a capas quedó a medias hace meses (las carpetas nuevas están casi vacías) y mantener dos estructuras confunde
  - opciones: Descartarla (recomendada) — se retiran el plan y las carpetas vacías; el código actual funciona y nadie la avanza desde hace meses | Retomarla por fases — se convierte en un plan con tareas propias | Aplazarla — el plan se queda tal cual y se revisa más adelante
  - respuesta: Retomarla por fases
  - ref: MIGRATION_PLAN.md
  - hecho: 2026-12-24
  - actualizada: 2026-12-24
- [x] #3 Documentar cómo está montado el sistema hoy
  - complejidad: media
  - porque: El mapa de documentación espera una arquitectura que no existe y quien llega nuevo empieza a ciegas
  - comprobar: docs/ARQUITECTURA.md describe el sistema tal y como es hoy (componentes, flujo ofensa→bloqueo, datos, despliegue) y coincide con el código; el mapa de docs lo enlaza
  - zona: docs/ARQUITECTURA.md, docs/README.md
  - nota: Integrada en main como 3a43ea5 (cherry-pick de be4c4b2). Verificado de primera mano: docs/ARQUITECTURA.md existe (202 líneas) con diagrama mermaid, componentes, flujo ofensa→bloqueo, modelo de datos, API/auth (incluye /healthz, /metrics, rate limiting, logs JSON de la 1.15.0) y despliegue real (6000/6001/6002 y trampas); el mapa docs/README.md lo enlaza. Solo .md, sin suite. El coder contrastó las afirmaciones contra app.py, storage.py, rules.py, blocking.py, sense.py/pfrest.py y el compose.
  - por: fulcrum:b830d2c4-3cbf-4a71-860e-01f21a0968b7
  - hecho: 2026-12-24 · 3a43ea5
  - actualizada: 2026-12-24

## #2 Completar la reorganización del código por capas
- porque: El usuario decidió retomar la reorganización por fases (pregunta #1, 24-12-2026); el plan de capas quedó a medias y mantener dos estructuras confunde
- ref: MIGRATION_PLAN.md

- [ ] #4 Completar la reorganización del código por capas
  - porque: Solo tiene sentido si se decide retomar el plan; hoy las capas nuevas están casi vacías
  - actualizada: 2026-12-24
- [ ] #5 Extraer la persistencia a repositorios manteniendo el comportamiento actual
  - complejidad: alta
  - porque: Fase 2 del plan de migración: separa el SQL de la lógica y permite testear sin BD; es la primera fase pendiente
  - comprobar: La suite entera pasa sin cambios de comportamiento; BlockManager, OffenseStore y OffenseRuleStore delegan la persistencia en repositorios con tests propios que no levantan la web
  - zona: mimosa/core/repositories, mimosa/core/blocking.py, mimosa/core/offenses.py, mimosa/core/rules.py, mimosa/core/storage.py, tests
  - nota: Encargada a un coder (Agent/claude) con Fulcrum MCP caído; ronda arquitectura aprobada por el usuario el 24-12
  - espera: operacion#3, operacion#5
  - devuelta: 2026-12-24 · Parcial, en main (1.15.1): BlockRepository (b86c643) y OffenseRepository (ed9c76d). Verificado: suite entera 119 passed, 3 skipped; SQL comparado con el anterior, equivalente. FALTA OffenseRuleStore: rules.py aún ejecuta su propio SQL y no hay RuleRepository. El coder terminó sin hacer esa parte.
  - actualizada: 2026-12-24
- [ ] #6 Extraer la lógica de negocio a servicios
  - porque: Fase 3 del plan: la lógica de bloqueos, ofensas y reglas queda testeable y desacoplada de la persistencia
  - espera: #5
  - actualizada: 2026-12-24
- [ ] #7 Separar los endpoints del API en módulos versionados
  - porque: Fase 4 del plan: app.py tiene 3.500 líneas con todos los endpoints mezclados y cuesta tocarlo sin romper
  - espera: #6
  - actualizada: 2026-12-24
- [ ] #8 Agrupar las integraciones de firewalls y plugins en su carpeta
  - porque: Fase 5 del plan: pfrest, sense y los plugins viven sueltos en core/ y la frontera con el resto no se ve
  - espera: #7
  - actualizada: 2026-12-24
- [ ] #9 Retirar el código antiguo y cerrar la migración
  - porque: Fase 6 del plan: sin este cierre conviven dos estructuras, que es el problema que motivó la decisión
  - espera: #8
  - actualizada: 2026-12-24
