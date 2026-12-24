"""Limitador en memoria de intentos fallidos de autenticación por clave (IP).

Ventana deslizante: cada fallo se apunta con su instante; cuando una clave
acumula ``max_failures`` fallos dentro de ``window_seconds``, queda castigada
durante ``penalty_seconds`` y cualquier intento en ese plazo debe rechazarse
con 429 (el llamante usa ``retry_after()`` para la cabecera ``Retry-After``).

Los intentos correctos no se registran, así que no cuentan para el límite.
Pensado para un solo proceso: el estado vive en memoria y se protege con un
``threading.Lock`` porque los handlers de FastAPI pueden correr en threadpool.
El reloj es inyectable (monotónico por defecto) para poder probar la ventana
y el castigo sin dormir.
"""
from __future__ import annotations

import threading
import time
from collections import deque
from typing import Callable, Deque, Dict

__all__ = ["FailureRateLimiter"]

# Cada cuántos registros de fallo se barren entradas caducadas para que el
# estado no crezca sin límite con claves que nunca vuelven.
_SWEEP_EVERY = 256


class FailureRateLimiter:
    def __init__(
        self,
        *,
        max_failures: int = 5,
        window_seconds: float = 60.0,
        penalty_seconds: float = 300.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_failures < 1:
            raise ValueError("max_failures debe ser >= 1")
        if window_seconds <= 0 or penalty_seconds <= 0:
            raise ValueError("window_seconds y penalty_seconds deben ser > 0")
        self.max_failures = max_failures
        self.window_seconds = float(window_seconds)
        self.penalty_seconds = float(penalty_seconds)
        self.clock = clock
        self._lock = threading.Lock()
        self._failures: Dict[str, Deque[float]] = {}
        self._penalized_until: Dict[str, float] = {}
        self._ops_since_sweep = 0

    def retry_after(self, key: str) -> float | None:
        """Segundos que quedan de castigo para ``key``, o ``None`` si no hay."""
        now = self.clock()
        with self._lock:
            until = self._penalized_until.get(key)
            if until is None:
                return None
            if now >= until:
                del self._penalized_until[key]
                return None
            return until - now

    def register_failure(self, key: str) -> None:
        """Apunta un intento fallido; castiga la clave si llega al umbral."""
        now = self.clock()
        with self._lock:
            attempts = self._failures.setdefault(key, deque())
            cutoff = now - self.window_seconds
            while attempts and attempts[0] <= cutoff:
                attempts.popleft()
            attempts.append(now)
            if len(attempts) >= self.max_failures:
                self._penalized_until[key] = now + self.penalty_seconds
                del self._failures[key]
            self._ops_since_sweep += 1
            if self._ops_since_sweep >= _SWEEP_EVERY:
                self._sweep(now)

    def _sweep(self, now: float) -> None:
        """Purga entradas caducadas. Llamar con el lock cogido."""
        self._ops_since_sweep = 0
        cutoff = now - self.window_seconds
        for key in [k for k, q in self._failures.items() if not q or q[-1] <= cutoff]:
            del self._failures[key]
        for key in [k for k, until in self._penalized_until.items() if now >= until]:
            del self._penalized_until[key]
