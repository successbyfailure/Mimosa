---
nombre: Seguridad
siguiente: 2
---

- #1 [aprendizaje] La IP del cliente se resuelve validando las cabeceras del proxy para que no se pueda suplantar
  - comprobado: 2026-12-23
  - enlaces: mimosa/core/client_ip.py
  En julio de 2026 se podía falsear la IP atacante inyectando `X-Forwarded-For`. Desde entonces `resolve_client_ip()` (mimosa/core/client_ip.py) prioriza `X-Real-IP`, después toma el **último** salto de `X-Forwarded-For`/`Forwarded`, y valida que el valor sea una IP real antes de usarlo; lo usan proxytrap y la app web. Si añades un endpoint que necesite la IP del cliente, usa esa función — nunca leas `X-Forwarded-For` a pelo.
