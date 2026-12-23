---
nombre: Seguridad de la aplicación
objetivo: Completar el endurecimiento pendiente: frenar la fuerza bruta y cerrar los flecos de la documentación de seguridad
prioridad: P1
estado: activa
creada: 2026-12-23
siguiente: 4
---

- [ ] #1 Limitar la frecuencia de peticiones para frenar la fuerza bruta
  - porque: El login y la API aceptan intentos ilimitados; era lo que quedaba vivo de la fase 1 del roadmap junto al HTTPS
  - zona: mimosa/web
  - ref: PROXIMOS_PASOS.md
  - actualizada: 2026-12-23
- [ ] #2 Forzar HTTPS y cabeceras de seguridad desde la propia aplicación
  - estado: borrador
  - porque: La UI pública ya va por HTTPS en el proxy; esto protegería también a quien la exponga sin proxy (HSTS, redirección, cabeceras)
  - zona: mimosa/web
  - ref: PROXIMOS_PASOS.md
  - actualizada: 2026-12-23
- [ ] #3 Reponer o retirar la auditoría de seguridad que la documentación promete
  - complejidad: baja
  - porque: La guía de contribución y el índice de documentación enlazan una auditoría que ya no está en el repo
  - zona: AGENTS.md, DOCUMENTATION.md
  - actualizada: 2026-12-23
