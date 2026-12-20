"""The EIP-712 domain includes chainId, so a signature is only valid on Sepolia.

Signatures here are real (eth_account); only the purchase lookup is mocked.
"""

import re
import time
from pathlib import Path
from unittest.mock import MagicMock

import fakeredis
import pytest
from eth_account import Account
from eth_account.messages import encode_typed_data
from web3 import Web3

from app.auth import eip712
from app.auth.nonce_store import RedisNonceStore, set_nonce_store

WALLET = Account.from_key("0x" + "11" * 32)
CONSTANTS_JS = (
    Path(__file__).resolve().parents[2] / "hypothesis-lab-demo/src/web3/constants.js"
)


@pytest.fixture(autouse=True)
def production(monkeypatch):
    monkeypatch.setattr(eip712, "APP_ENV", "production")
    set_nonce_store(RedisNonceStore(fakeredis.FakeRedis()))
    yield
    set_nonce_store(None)


def _verify(chain_id, nonce=1):
    """Sign for ``chain_id`` (None: leave it out of the domain), then verify."""
    timestamp = int(time.time())
    domain = {
        "name": "BioBlockAnalytics",
        "version": "1",
        "verifyingContract": eip712.DOCUMENT_STORAGE_ADDRESS,
    }
    if chain_id is not None:
        domain["chainId"] = chain_id
    message = {
        "datasetCID": "QmTest",
        "timestamp": timestamp,
        "nonce": nonce,
        "requestHash": "abc",
    }
    signed = WALLET.sign_message(encode_typed_data(domain, eip712.EIP712_TYPES, message))

    w3 = MagicMock()
    w3.eth.account = Web3().eth.account
    w3.eth.contract.return_value.functions.hasPurchased.return_value.call.return_value = True
    return eip712.verify_signature(
        WALLET.address, "QmTest", signed.signature, timestamp, nonce, "abc", w3=w3
    )


def test_sepolia_signature_accepted():
    assert _verify(11155111) is True


@pytest.mark.parametrize("chain_id", [1, 31337, None])
def test_other_chain_or_no_chain_rejected(chain_id):
    assert _verify(chain_id) is False


def test_rejected_chain_does_not_use_up_nonce():
    assert _verify(1, nonce=7) is False
    assert _verify(11155111, nonce=7) is True


def test_frontend_uses_the_same_chain():
    js = CONSTANTS_JS.read_text()
    assert re.search(r"SEPOLIA_CHAIN_ID = (\d+)", js).group(1) == str(eip712.SEPOLIA_CHAIN_ID)
    domain = re.search(r"EIP712_DOMAIN = \{(.*?)\}", js, re.S).group(1)
    assert "chainId: SEPOLIA_CHAIN_ID" in domain
