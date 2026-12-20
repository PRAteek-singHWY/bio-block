"""EIP-712 signature verification with environment-aware security guards."""

from __future__ import annotations

import logging
import os
import time
from typing import Optional

from app.auth.nonce_store import NonceStoreError, get_nonce_store

try:
    from web3 import Web3
    from eth_account.messages import encode_typed_data
except ImportError:
    Web3 = None  # type: ignore[misc, assignment]

logger = logging.getLogger(__name__)

APP_ENV = os.getenv("APP_ENV", "production")
_SAFE_ENVS = {"test", "development"}

# ── Fail-fast: production MUST have web3.py installed ──────────────────
if Web3 is None and APP_ENV not in _SAFE_ENVS:
    raise RuntimeError(
        "web3.py is required in production but is not installed. "
        "Set APP_ENV=test or APP_ENV=development to skip crypto checks."
    )

from app.config import (
    DOCUMENT_STORAGE_ADDRESS,
    MAX_CLOCK_SKEW_SECONDS,
    SEPOLIA_RPC_URL,
    SIGNATURE_EXPIRY_SECONDS,
)

EIP712_TYPES = {
    "AnalyticsRequest": [
        {"name": "datasetCID", "type": "string"},
        {"name": "timestamp", "type": "uint256"},
        {"name": "nonce", "type": "uint256"},
        {"name": "requestHash", "type": "string"},
    ]
}

# Must match EIP712_DOMAIN in hypothesis-lab-demo/src/web3/constants.js
SEPOLIA_CHAIN_ID = 11155111
EIP712_DOMAIN = {
    "name": "BioBlockAnalytics",
    "version": "1",
    "chainId": SEPOLIA_CHAIN_ID,
}

# Minimal ABI — only the one read we need.
# Solidity mapping: hasPurchased(string ipfsHash, address buyer)
DOCUMENT_STORAGE_ABI = [
    {
        "inputs": [
            {"internalType": "string", "name": "", "type": "string"},
            {"internalType": "address", "name": "", "type": "address"},
        ],
        "name": "hasPurchased",
        "outputs": [{"internalType": "bool", "name": "", "type": "bool"}],
        "stateMutability": "view",
        "type": "function",
    }
]

DEFAULT_SEPOLIA_RPC = "https://rpc.sepolia.org"


def verify_signature(
    wallet_address: str,
    dataset_cid: str,
    signature: str,
    timestamp: int,
    nonce: int,
    request_hash: str,
    w3: Optional["Web3"] = None,
) -> bool:
    """Verify an EIP-712 AnalyticsRequest signature.

    Checks (in order):
      1. Timestamp not older than 5 minutes and not more than 30s in the future.
      2. Nonce not already used by this wallet (early reject).
      3. Recovered signer matches the claimed wallet address.
      4. Wallet has purchased the dataset on-chain (hasPurchased mapping).
      5. Nonce claimed atomically, only after every check above passed, so
         an invalid request cannot use up the wallet's nonce.

    Used nonces live in the shared nonce store (Redis in production, see
    ``app.auth.nonce_store``). If the store cannot be reached the request
    is rejected.

    In test/development environments (``APP_ENV``), steps 3-4 are skipped
    so tests can run without ``web3.py``.  In production the full
    verification pipeline is enforced.
    """

    # ── Timestamp window (all environments) ────────────────────────────
    now = int(time.time())
    if timestamp > now + MAX_CLOCK_SKEW_SECONDS:
        return False  # signed in the future
    if now - timestamp > SIGNATURE_EXPIRY_SECONDS:
        return False  # expired

    # ── Replay protection (all environments) ───────────────────────────
    wallet_key = wallet_address.lower()
    try:
        store = get_nonce_store(APP_ENV, frozenset(_SAFE_ENVS))
        if store.is_used(wallet_key, nonce):
            return False
    except NonceStoreError:
        logger.error("Nonce store unavailable, rejecting request (fail closed)")
        return False

    # ── Environment gate ───────────────────────────────────────────────
    if APP_ENV in _SAFE_ENVS:
        logger.debug(
            "APP_ENV=%s — skipping crypto verification (non-production)",
            APP_ENV,
        )
        return _claim_nonce(store, wallet_key, nonce)

    if w3 is None:
        if Web3 is None:
            raise RuntimeError("web3.py is required in production.")
        w3 = Web3(Web3.HTTPProvider(SEPOLIA_RPC_URL or DEFAULT_SEPOLIA_RPC))

    # --- Signer recovery ---
    typed_data = {
        "types": {
            "EIP712Domain": [
                {"name": "name", "type": "string"},
                {"name": "version", "type": "string"},
                {"name": "chainId", "type": "uint256"},
                {"name": "verifyingContract", "type": "address"},
            ],
            **EIP712_TYPES,
        },
        "primaryType": "AnalyticsRequest",
        "domain": {**EIP712_DOMAIN, "verifyingContract": DOCUMENT_STORAGE_ADDRESS},
        "message": {
            "datasetCID": dataset_cid,
            "timestamp": timestamp,
            "nonce": nonce,
            "requestHash": request_hash,
        },
    }
    try:
        encoded = encode_typed_data(full_message=typed_data)
        signer = w3.eth.account.recover_message(encoded, signature=signature)
    except Exception:
        return False  # malformed signature

    if signer.lower() != wallet_key:
        return False

    # --- On-chain purchase check ---
    try:
        contract = w3.eth.contract(
            address=Web3.to_checksum_address(DOCUMENT_STORAGE_ADDRESS),
            abi=DOCUMENT_STORAGE_ABI,
        )
        purchased = contract.functions.hasPurchased(
            dataset_cid,
            Web3.to_checksum_address(wallet_address),
        ).call()
    except Exception:
        return False  # RPC failure — fail closed

    if not purchased:
        return False

    # Every check passed: only now is the nonce used up.
    return _claim_nonce(store, wallet_key, nonce)


def _claim_nonce(store, wallet_key: str, nonce: int) -> bool:
    """Claim the nonce atomically; False if it was taken or the store is down."""
    try:
        return store.claim(wallet_key, nonce)
    except NonceStoreError:
        logger.error("Nonce store unavailable, rejecting request (fail closed)")
        return False


def clear_nonces(wallet_address: Optional[str] = None) -> None:
    """Clear stored nonces for a wallet (or all wallets)."""
    get_nonce_store(APP_ENV, frozenset(_SAFE_ENVS)).clear(wallet_address)

