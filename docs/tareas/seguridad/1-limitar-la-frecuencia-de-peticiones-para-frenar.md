# Limitar la frecuencia de peticiones para frenar la fuerza bruta

## Qué cambia
- Limitador en memoria (ventana deslizante por IP) sobre `POST /api/auth/login` (`mimosa/web/app.py`): a partir de N intentos fallidos por IP en la ventana responde 429 con `Retry-After`.
- La IP se obtiene con `resolve_client_ip()`, ya fiable tras seguridad#5 (solo proxies de confianza).
- Mismo tratamiento, si sale barato, para los endpoints autenticados por token (ingest de MimosaNPM, Home Assistant): 429 tras una ráfaga de tokens inválidos.
- Sin dependencias nuevas (nada de slowapi): con un solo proceso basta un dict con lock.

## Qué queda fuera
- Persistencia de contadores entre reinicios, límites por usuario autenticado, fail2ban/WAF externos.
- Limitar la API entera para usuarios ya autenticados.

## Decidido
- Umbral y ventana configurables con valores por defecto sensatos (5 fallos/60 s, castigo 300 s); los intentos correctos no cuentan para el límite.
