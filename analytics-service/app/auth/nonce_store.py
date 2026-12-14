"""Shared store of used EIP-712 nonces.

A nonce is claimed once, atomically, and only after a request has passed every
other check, so an invalid request cannot use up someone else's nonce.

In production the store is Redis (``REDIS_URL``): every Uvicorn worker shares
it and it survives restarts. When Redis cannot be reached the caller must
reject the request (fail closed). Tests and local development fall back to an
in-memory store when ``REDIS_URL`` is not set.
"""

from __future__ import annotations

import os
import threading
import time
from typing import Dict, Optional

import redis

# A signature is accepted up to 5 minutes either side of its timestamp, so a
# nonce has to be remembered for at least that 10-minute span.
NONCE_TTL_SECONDS = 600

_KEY_PREFIX = "bioblock:eip712:nonce:"


class NonceStoreError(Exception):
    """The nonce store could not be reached. Callers must fail closed."""


def _key(wallet_address: str, nonce: object) -> str:
    return f"{_KEY_PREFIX}{wallet_address.lower()}:{nonce}"


class RedisNonceStore:
    """Nonces kept in Redis, shared by all workers and kept across restarts."""

    def __init__(self, client: "redis.Redis", ttl_seconds: int = NONCE_TTL_SECONDS) -> None:
        self._client = client
        self._ttl = ttl_seconds

    def is_used(self, wallet_address: str, nonce: int) -> bool:
        try:
            return bool(self._client.exists(_key(wallet_address, nonce)))
        except redis.RedisError as exc:
            raise NonceStoreError(str(exc)) from exc

    def claim(self, wallet_address: str, nonce: int) -> bool:
        """Mark the nonce as used. Returns False if it was already used.

        ``SET NX EX`` checks and claims in one step, so two workers handling
        the same request at the same time cannot both succeed.
        """
        try:
            return bool(
                self._client.set(_key(wallet_address, nonce), "1", nx=True, ex=self._ttl)
            )
        except redis.RedisError as exc:
            raise NonceStoreError(str(exc)) from exc

    def clear(self, wallet_address: Optional[str] = None) -> None:
        pattern = _key(wallet_address, "*") if wallet_address else f"{_KEY_PREFIX}*"
        try:
            for key in self._client.scan_iter(match=pattern):
                self._client.delete(key)
        except redis.RedisError as exc:
            raise NonceStoreError(str(exc)) from exc


class MemoryNonceStore:
    """In-process store for tests and local development only.

    It is not shared between workers and is lost on restart, so it is never
    used in production.
    """

    def __init__(self, ttl_seconds: int = NONCE_TTL_SECONDS) -> None:
        self._ttl = ttl_seconds
        self._expires_at: Dict[str, float] = {}
        self._lock = threading.Lock()

    def _live(self, key: str, now: float) -> bool:
        expires_at = self._expires_at.get(key)
        if expires_at is None:
            return False
        if expires_at <= now:
            del self._expires_at[key]
            return False
        return True

    def is_used(self, wallet_address: str, nonce: int) -> bool:
        with self._lock:
            return self._live(_key(wallet_address, nonce), time.monotonic())

    def claim(self, wallet_address: str, nonce: int) -> bool:
        key = _key(wallet_address, nonce)
        with self._lock:
            now = time.monotonic()
            if self._live(key, now):
                return False
            self._expires_at[key] = now + self._ttl
            return True

    def clear(self, wallet_address: Optional[str] = None) -> None:
        with self._lock:
            if wallet_address is None:
                self._expires_at.clear()
                return
            prefix = _key(wallet_address, "")
            for key in [k for k in self._expires_at if k.startswith(prefix)]:
                del self._expires_at[key]


_store: Optional[object] = None
_store_lock = threading.Lock()


def get_nonce_store(app_env: str, safe_envs: frozenset = frozenset({"test", "development"})):
    """Return the process-wide nonce store, creating it on first use.

    ``REDIS_URL`` set: Redis. Not set: memory in test/development; in any
    other environment this raises ``NonceStoreError`` so the request is
    rejected rather than silently using a store that workers do not share.
    """
    global _store
    if _store is not None:
        return _store
    with _store_lock:
        if _store is None:
            url = os.getenv("REDIS_URL")
            if url:
                _store = RedisNonceStore(
                    redis.Redis.from_url(url, socket_timeout=2, socket_connect_timeout=2)
                )
            elif app_env in safe_envs:
                _store = MemoryNonceStore()
            else:
                raise NonceStoreError("REDIS_URL is not set; it is required in production")
    return _store


def set_nonce_store(store: Optional[object]) -> None:
    """Replace the nonce store (``None`` resets it). Used by tests."""
    global _store
    with _store_lock:
        _store = store
