"""Replay protection backed by a shared nonce store (Redis).

Covers the points agreed in healthyinc/bio-block#287:
  - a nonce is claimed atomically, only after the signature and purchase
    checks pass, so an invalid request cannot use up a wallet's nonce;
  - the nonce is kept for at least ten minutes;
  - used nonces are shared by all workers and survive a restart;
  - in production, a Redis failure rejects the request (fail closed).
"""

import time
from unittest import mock

import fakeredis
import pytest

import app.auth.eip712 as eip712
from app.auth.nonce_store import (
    NONCE_TTL_SECONDS,
    MemoryNonceStore,
    NonceStoreError,
    RedisNonceStore,
    get_nonce_store,
    set_nonce_store,
)

WALLET = "0x1234567890abcdef1234567890abcdef12345678"
OTHER = "0x9999999999999999999999999999999999999999"


@pytest.fixture
def server():
    return fakeredis.FakeServer()


@pytest.fixture
def redis_store(server):
    store = RedisNonceStore(fakeredis.FakeRedis(server=server))
    set_nonce_store(store)
    yield store
    set_nonce_store(None)


@pytest.fixture
def production(monkeypatch):
    monkeypatch.setattr(eip712, "APP_ENV", "production")


def _w3(signer=WALLET, purchased=True):
    """A stand-in for web3: who signed, and whether they bought the dataset."""
    w3 = mock.MagicMock()
    w3.eth.account.recover_message.return_value = signer
    w3.eth.contract.return_value.functions.hasPurchased.return_value.call.return_value = purchased
    return w3


def _verify(nonce, w3=None, timestamp=None):
    return eip712.verify_signature(
        WALLET, "QmCID", "0xsig", timestamp or int(time.time()), nonce, "hash", w3=w3
    )


class TestRedisNonceStore:

    def test_claim_once(self, redis_store):
        assert redis_store.claim(WALLET, 1)
        assert not redis_store.claim(WALLET, 1)

    def test_nonce_kept_at_least_ten_minutes(self, redis_store, server):
        redis_store.claim(WALLET, 1)
        ttl = fakeredis.FakeRedis(server=server).ttl(f"bioblock:eip712:nonce:{WALLET}:1")
        assert NONCE_TTL_SECONDS >= 600
        assert NONCE_TTL_SECONDS - 5 <= ttl <= NONCE_TTL_SECONDS

    def test_wallet_address_case_does_not_matter(self, redis_store):
        assert redis_store.claim(WALLET.upper().replace("0X", "0x"), 5)
        assert not redis_store.claim(WALLET, 5)

    def test_shared_by_workers_and_kept_across_restart(self, server):
        # Two stores on the same Redis = two workers, or one worker before and after a restart.
        first = RedisNonceStore(fakeredis.FakeRedis(server=server))
        second = RedisNonceStore(fakeredis.FakeRedis(server=server))
        assert first.claim(WALLET, 7)
        assert second.is_used(WALLET, 7)
        assert not second.claim(WALLET, 7)

    def test_redis_down_raises(self, server):
        store = RedisNonceStore(fakeredis.FakeRedis(server=server))
        server.connected = False
        with pytest.raises(NonceStoreError):
            store.claim(WALLET, 1)
        with pytest.raises(NonceStoreError):
            store.is_used(WALLET, 1)

    def test_clear_one_wallet(self, redis_store):
        redis_store.claim(WALLET, 1)
        redis_store.claim(OTHER, 1)
        redis_store.clear(WALLET)
        assert redis_store.claim(WALLET, 1)
        assert not redis_store.claim(OTHER, 1)


class TestVerifySignatureWithRedis:

    def test_replay_refused_after_restart(self, production, server):
        set_nonce_store(RedisNonceStore(fakeredis.FakeRedis(server=server)))
        ts = int(time.time())
        assert _verify(11, _w3(), ts)
        # "Restart": a brand new store, same Redis.
        set_nonce_store(RedisNonceStore(fakeredis.FakeRedis(server=server)))
        assert not _verify(11, _w3(), ts)
        set_nonce_store(None)

    def test_wrong_signer_does_not_use_up_nonce(self, production, redis_store):
        assert not _verify(21, _w3(signer=OTHER))
        assert _verify(21, _w3())

    def test_not_purchased_does_not_use_up_nonce(self, production, redis_store):
        assert not _verify(22, _w3(purchased=False))
        assert _verify(22, _w3())

    def test_rpc_failure_does_not_use_up_nonce(self, production, redis_store):
        broken = _w3()
        broken.eth.contract.side_effect = ConnectionError("rpc down")
        assert not _verify(23, broken)
        assert _verify(23, _w3())

    def test_expired_request_does_not_use_up_nonce(self, production, redis_store):
        assert not _verify(24, _w3(), timestamp=int(time.time()) - 400)
        assert _verify(24, _w3())

    def test_redis_down_fails_closed(self, production, server):
        set_nonce_store(RedisNonceStore(fakeredis.FakeRedis(server=server)))
        server.connected = False
        assert not _verify(31, _w3())
        set_nonce_store(None)

    def test_redis_down_after_checks_fails_closed(self, production, server):
        store = RedisNonceStore(fakeredis.FakeRedis(server=server))
        set_nonce_store(store)
        with mock.patch.object(store, "claim", side_effect=NonceStoreError("down")):
            assert not _verify(32, _w3())
        set_nonce_store(None)

    def test_production_without_redis_url_fails_closed(self, production, monkeypatch):
        monkeypatch.delenv("REDIS_URL", raising=False)
        set_nonce_store(None)
        assert not _verify(41, _w3())


class TestStoreSelection:

    def teardown_method(self):
        set_nonce_store(None)

    def test_memory_only_in_test_and_development(self, monkeypatch):
        monkeypatch.delenv("REDIS_URL", raising=False)
        set_nonce_store(None)
        assert isinstance(get_nonce_store("test"), MemoryNonceStore)
        set_nonce_store(None)
        with pytest.raises(NonceStoreError):
            get_nonce_store("production")

    def test_redis_when_url_is_set(self, monkeypatch):
        monkeypatch.setenv("REDIS_URL", "redis://localhost:6379/0")
        set_nonce_store(None)
        assert isinstance(get_nonce_store("production"), RedisNonceStore)
