# Comprobar que los bloqueos guardados y los del firewall vuelven a cuadrar

## Qué cambia
- `sync_with_firewall()` (`mimosa/core/blocking.py:669`) itera `self._blocks` y llama a `purge_expired()` sin tomar `self._lock`; `history()` (línea 471) y otros agregados leen `self._history` igual. Con el bucle de mantenimiento y las peticiones web a la vez salta «RuntimeError: dictionary changed size during iteration» (visto en el arranque del 23-12-2026) y el sync aborta a mitad: causa probable de la deriva BD↔alias.
- Arreglo: tomar el lock (o copiar instantáneas de `_blocks`/`_history` bajo el lock) en `sync_with_firewall`, `history` y los demás lectores que señaló la revisión de dic-2026.
- Tras el arreglo y su despliegue, comparar el nº de bloqueos activos en la BD con las IPs del alias de pfSense y dejar constancia del resultado en esta tarea.

## Qué queda fuera
- Rediseñar el modelo de concurrencia (colas, asyncio): solo cerrar las lecturas sin lock.
- El apply del alias de pfrest, ya corregido en 1.13.1.

## Decidido
- Reproducirlo primero con un test de concurrencia que falle antes del arreglo y pase después.
