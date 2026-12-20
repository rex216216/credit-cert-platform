"""
Unit tests for the crypto core — runnable WITHOUT AWS credentials.

    pip install pytest
    pytest test_service.py -v

Uses local fakes that mirror the KMS/DynamoDB behavior we rely on:
  - LocalHmac implements HMAC-SHA-256 with hmac.compare_digest (the same
    algorithm and constant-time comparison KMS GenerateMac/VerifyMac use),
    including "disabled key -> verification just fails".
  - InMemoryStore mirrors MappingStore's get/put/mark semantics.

The scenarios below are the attack tests from the security review — each
maps to a DESIGN.md section. Run these again as integration tests against
real KMS + DynamoDB before the demo.
"""

import base64
import hmac as hmac_mod
import json
import secrets
from datetime import date, timedelta

import pytest

from certificate import build_certificate_bytes, decode_blob, encode_blob, parse_certificate
from service import IssuanceNotAllowed, issue_certificate, verify_certificate


# ---------------------------------------------------------------------------
# Local fakes (no AWS)
# ---------------------------------------------------------------------------


class LocalHmac:
    """Stand-in for KmsHmacClient backed by Python's hmac module."""

    def __init__(self):
        self._keys: dict[str, bytes] = {}
        self._disabled: set[str] = set()

    def create_company_key(self, company_id: str) -> str:
        key_id = f"key-{secrets.token_hex(8)}"
        self._keys[key_id] = secrets.token_bytes(32)
        return key_id

    def generate_mac(self, key_id: str, message: bytes) -> bytes:
        assert key_id not in self._disabled, "must never MAC with a disabled key"
        return hmac_mod.digest(self._keys[key_id], message, "sha256")

    def verify_mac(self, key_id: str, message: bytes, mac: bytes) -> bool:
        if key_id in self._disabled or key_id not in self._keys:
            return False  # KMS: disabled key -> ClientError -> False
        expected = hmac_mod.digest(self._keys[key_id], message, "sha256")
        return hmac_mod.compare_digest(expected, mac)  # constant-time (§3)

    def disable_key(self, key_id: str) -> None:
        self._disabled.add(key_id)


class InMemoryStore:
    """Stand-in for MappingStore."""

    def __init__(self):
        self.items: dict[str, dict] = {}

    def get_active_key_id(self, company_id: str):
        item = self.items.get(company_id)
        if not item or item["status"] != "active":
            return None
        return item["key_id"]

    def put_new_mapping(self, company_id, key_id, lei, issue_date, expiry_date):
        self.items[company_id] = {
            "company_id": company_id,
            "key_id": key_id,
            "lei": lei,
            "issue_date": issue_date,
            "expiry_date": expiry_date,
            "status": "active",
        }

    def mark_status(self, company_id, status):
        self.items[company_id]["status"] = status


def always_reviewed(company_id: str) -> bool:
    return True


def never_reviewed(company_id: str) -> bool:
    return False


@pytest.fixture
def env():
    return LocalHmac(), InMemoryStore()


def issue(kms, store, company="C123", level="A", reviewed=always_reviewed):
    return issue_certificate(
        kms, store, company, level, lei="5493001KJTIIGC8Y1R12",
        has_reviewed_scoring_record=reviewed,
    )


# ---------------------------------------------------------------------------
# Happy path
# ---------------------------------------------------------------------------


def test_issue_then_verify_succeeds(env):
    kms, store = env
    blob = issue(kms, store)
    assert verify_certificate(kms, store, blob) is True


def test_certificate_contains_all_identifying_fields_and_nonce(env):
    # DESIGN.md §3 + §4.1: identifying fields and a 128-bit nonce inside the JSON
    kms, store = env
    blob = issue(kms, store)
    cert_bytes, _ = decode_blob(blob)
    fields = parse_certificate(cert_bytes)
    assert fields.company_id == "C123"
    assert fields.credibility_level == "A"
    assert len(bytes.fromhex(fields.nonce)) == 16  # 128 bits


# ---------------------------------------------------------------------------
# Attack: tampering (the core HMAC property)
# ---------------------------------------------------------------------------


def test_tampering_with_one_byte_fails(env):
    kms, store = env
    blob = issue(kms, store)
    raw = bytearray(base64.b64decode(blob["certificate"]))
    raw[10] ^= 0x01  # flip one bit
    tampered = dict(blob, certificate=base64.b64encode(bytes(raw)).decode())
    assert verify_certificate(kms, store, tampered) is False


def test_upgrading_credibility_level_fails(env):
    # The classic fraud: SME edits their level from "B" to "A".
    kms, store = env
    blob = issue(kms, store, level="B")
    cert_bytes, _ = decode_blob(blob)
    cert = json.loads(cert_bytes)
    cert["credibilityLevel"] = "A"
    forged_bytes = json.dumps(cert, separators=(",", ":"), sort_keys=True).encode()
    forged = dict(blob, certificate=base64.b64encode(forged_bytes).decode())
    assert verify_certificate(kms, store, forged) is False


# ---------------------------------------------------------------------------
# Attack: replay after re-issuance (DESIGN.md §3 — key lifecycle = revocation)
# ---------------------------------------------------------------------------


def test_old_certificate_dies_when_new_one_is_issued(env):
    # Downgrade fraud: company had "A", gets downgraded to "C", tries to
    # keep showing banks the old "A" cert. Must fail.
    kms, store = env
    old_blob = issue(kms, store, level="A")
    assert verify_certificate(kms, store, old_blob) is True

    new_blob = issue(kms, store, level="C")
    assert verify_certificate(kms, store, new_blob) is True
    assert verify_certificate(kms, store, old_blob) is False  # old key gone


def test_only_one_valid_certificate_per_company(env):
    kms, store = env
    blobs = [issue(kms, store) for _ in range(3)]
    results = [verify_certificate(kms, store, b) for b in blobs]
    assert results == [False, False, True]  # only the newest survives


# ---------------------------------------------------------------------------
# Attack: brute-force with a stolen tag (DESIGN.md §4.1 — the ex-employee)
# ---------------------------------------------------------------------------


def test_stolen_tag_cannot_be_matched_by_guessing_fields(env):
    # Attacker knows companyID, guesses dates + level correctly, but does
    # not know the nonce. Their reconstructed cert must not verify.
    kms, store = env
    blob = issue(kms, store, level="A")
    stolen_tag = blob["tag"]

    cert_bytes, _ = decode_blob(blob)
    real = json.loads(cert_bytes)
    guess = dict(real)  # attacker "guesses" every visible field correctly...
    guess["nonce"] = secrets.token_hex(16)  # ...but cannot know the nonce
    guess_bytes = json.dumps(guess, separators=(",", ":"), sort_keys=True).encode()

    forged = {
        "certificate": base64.b64encode(guess_bytes).decode(),
        "tag": stolen_tag,
    }
    assert verify_certificate(kms, store, forged) is False


# ---------------------------------------------------------------------------
# Attack: DoS via failed verifications (DESIGN.md §4.2)
# ---------------------------------------------------------------------------


def test_failed_verifications_never_change_state(env):
    # Hammer the verify API with garbage; the real certificate must still
    # verify afterwards, and the key must still be enabled.
    kms, store = env
    blob = issue(kms, store)

    for _ in range(100):
        garbage = {
            "certificate": base64.b64encode(secrets.token_bytes(64)).decode(),
            "tag": base64.b64encode(secrets.token_bytes(32)).decode(),
        }
        assert verify_certificate(kms, store, garbage) is False

    assert verify_certificate(kms, store, blob) is True  # key survived


# ---------------------------------------------------------------------------
# Byte-exactness (DESIGN.md §4.3) — the JSON re-serialization trap
# ---------------------------------------------------------------------------


def test_base64_blob_survives_json_round_trips(env):
    # Simulate the bank's backend parsing and re-serializing the OUTER
    # transport JSON (this happens constantly in web frameworks). The
    # inner base64 payload must be untouched and still verify.
    kms, store = env
    blob = issue(kms, store)
    round_tripped = json.loads(json.dumps(json.loads(json.dumps(blob))))
    assert verify_certificate(kms, store, round_tripped) is True


def test_reserialized_inner_json_fails_even_untampered(env):
    # Demonstrates WHY we base64-wrap: the same JSON data re-serialized
    # with different key order is a different byte string, so the MAC no
    # longer matches. (This is expected-fail-by-design behavior; the
    # base64 wrapping in §4.3 exists so this never happens in transit.)
    kms, store = env
    blob = issue(kms, store)
    cert_bytes, _ = decode_blob(blob)
    data = json.loads(cert_bytes)
    reserialized = json.dumps(data, indent=2).encode()  # same data, new bytes
    assert reserialized != cert_bytes
    same_data_new_bytes = dict(
        blob, certificate=base64.b64encode(reserialized).decode()
    )
    assert verify_certificate(kms, store, same_data_new_bytes) is False


# ---------------------------------------------------------------------------
# Issuance guard (DESIGN.md §4.5)
# ---------------------------------------------------------------------------


def test_issuance_without_reviewed_scoring_record_is_refused(env):
    kms, store = env
    with pytest.raises(IssuanceNotAllowed):
        issue(kms, store, reviewed=never_reviewed)
    # And nothing was created: no active key mapping exists.
    assert store.get_active_key_id("C123") is None


def test_expired_certificate_returns_false(env):
    from datetime import date, timedelta

    kms, store = env
    blob = issue(kms, store)
    key_id = store.get_active_key_id("C123")
    old_issue = date.today() - timedelta(days=200)
    old_expiry = date.today() - timedelta(days=1)
    cert_bytes = build_certificate_bytes("C123", "A", old_issue, old_expiry)
    tag = kms.generate_mac(key_id, cert_bytes)
    expired_blob = encode_blob(cert_bytes, tag)
    assert verify_certificate(kms, store, expired_blob) is False


# ---------------------------------------------------------------------------
# Malformed input never crashes the verifier
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_blob",
    [
        {},
        {"certificate": "!!!not-base64!!!", "tag": "AAAA"},
        {"certificate": base64.b64encode(b"not json").decode(), "tag": "AAAA"},
        {
            "certificate": base64.b64encode(b'{"companyID": "C123"}').decode(),
            "tag": base64.b64encode(b"x" * 32).decode(),
        },  # valid JSON, missing fields
    ],
)
def test_malformed_blobs_return_false_not_crash(env, bad_blob):
    kms, store = env
    assert verify_certificate(kms, store, bad_blob) is False
