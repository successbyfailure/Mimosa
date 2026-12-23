---
nombre: Observabilidad
objetivo: Saber cómo está el servicio sin entrar a mirarlo: salud, métricas y logs
prioridad: P2
estado: activa
creada: 2026-12-23
siguiente: 4
---

- [ ] #1 Dar un punto de salud para vigilar el servicio desde fuera
  - estado: borrador
  - porque: No hay forma barata de saber si el firewall, la BD y los plugins están bien; un chequeo permitiría alertar al caerse
  - ref: PROXIMOS_PASOS.md
  - actualizada: 2026-12-23
- [ ] #2 Exportar métricas para Prometheus y montar paneles
  - estado: borrador
  - porque: El roadmap lo propone para ver tasas de bloqueo y latencias del firewall sin entrar en la app
  - ref: PROXIMOS_PASOS.md
  - actualizada: 2026-12-23
- [ ] #3 Pasar los logs a formato estructurado
  - estado: borrador
  - porque: El roadmap propone JSON con identificadores de traza para poder ingerir y correlar los logs
  - ref: PROXIMOS_PASOS.md
  - actualizada: 2026-12-23
