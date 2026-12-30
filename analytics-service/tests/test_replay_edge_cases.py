"""Edge cases for replay protection, with real EIP-712 signatures.

Only the on-chain purchase lookup is mocked. The nonce store is Redis
(fakeredis), as in production.
"""

import threading
import time
from unittest.mock import MagicMock

import fakeredis
import pytest
from eth_account import Account
from eth_account.messages import encode_typed_data
from web3 import Web3

from app.auth import eip712
from app.auth.nonce_store import NONCE_TTL_SECONDS, RedisNonceStore, set_nonce_store
from app.config import MAX_CLOCK_SKEW_SECONDS, SIGNATURE_EXPIRY_SECONDS

ALICE = Account.from_key("0x" + "11" * 32)
BOB = Account.from_key("0x" + "22" * 32)
UINT256_MAX = 2**256 - 1


@pytest.fixture(autouse=True)
def redis_client(monkeypatch):
    monkeypatch.setattr(eip712, "APP_ENV", "production")
    client = fakeredis.FakeRedis()
    set_nonce_store(RedisNonceStore(client))
    yield client
    set_nonce_store(None)


def _w3():
    w3 = MagicMock()
    w3.eth.account = Web3().eth.account
    w3.eth.contract.return_value.functions.hasPurchased.return_value.call.return_value = True
    return w3


def _sign(account, nonce, cid="QmTest"):
    timestamp = int(time.time())
    domain = {**eip712.EIP712_DOMAIN, "verifyingContract": eip712.DOCUMENT_STORAGE_ADDRESS}
    message = {"datasetCID": cid, "timestamp": timestamp, "nonce": nonce, "requestHash": "abc"}
    signed = account.sign_message(encode_typed_data(domain, eip712.EIP712_TYPES, message))
    return dict(dataset_cid=cid, signature=signed.signature, timestamp=timestamp,
                nonce=nonce, request_hash="abc")


def _verify(wallet_address, req, **override):
    return eip712.verify_signature(wallet_address=wallet_address, **{**req, **override}, w3=_w3())


def _stored(client):
    return len(client.keys("bioblock:eip712:nonce:*"))


def test_same_nonce_from_two_wallets_both_accepted():
    assert _verify(ALICE.address, _sign(ALICE, 42))
    assert _verify(BOB.address, _sign(BOB, 42))


def test_nonce_is_per_wallet_not_per_dataset():
    assert _verify(ALICE.address, _sign(ALICE, 42, cid="QmOne"))
    assert not _verify(ALICE.address, _sign(ALICE, 42, cid="QmTwo"))


def test_replay_with_different_address_case_refused():
    req = _sign(ALICE, 7)
    lower = ALICE.address.lower()
    upper = "0x" + ALICE.address[2:].upper()
    assert _verify(lower, req)
    assert not _verify(ALICE.address, req)
    assert not _verify(upper, req)


@pytest.mark.parametrize("nonce", [0, UINT256_MAX])
def test_smallest_and_largest_nonce_accepted_once(nonce):
    req = _sign(ALICE, nonce)
    assert _verify(ALICE.address, req)
    assert not _verify(ALICE.address, req)


@pytest.mark.parametrize("bad_nonce", [UINT256_MAX + 1, -1])
def test_nonce_outside_uint256_refused_and_not_stored(redis_client, bad_nonce):
    req = _sign(ALICE, UINT256_MAX if bad_nonce > 0 else 0)
    assert not _verify(ALICE.address, req, nonce=bad_nonce)
    assert _stored(redis_client) == 0


def test_same_request_from_many_threads_accepted_once():
    req = _sign(ALICE, 99)
    results = []
    lock = threading.Lock()

    def attempt():
        ok = _verify(ALICE.address, req)
        with lock:
            results.append(ok)

    threads = [threading.Thread(target=attempt) for _ in range(50)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count(True) == 1


def test_nonce_kept_longer_than_a_signature_stays_valid(redis_client):
    req = _sign(ALICE, 5)
    assert _verify(ALICE.address, req)
    ttl = redis_client.ttl(f"bioblock:eip712:nonce:{ALICE.address.lower()}:5")
    assert ttl > SIGNATURE_EXPIRY_SECONDS + MAX_CLOCK_SKEW_SECONDS
    assert NONCE_TTL_SECONDS > SIGNATURE_EXPIRY_SECONDS + MAX_CLOCK_SKEW_SECONDS
