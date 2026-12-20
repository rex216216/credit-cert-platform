"""
Issuance and verification orchestration — the two Lambda entry points
described in DESIGN.md §6 and §4.5.

Deliberately depends on abstractions (KmsHmacClient, MappingStore, and a
scoring-record checker callback) rather than reaching into boto3 directly,
so this module is unit-testable without AWS credentials (see test_service.py).
"""

from datetime import date, timedelta
from typing import Callable

from certificate import (
    CertificateFormatError,
    build_certificate_bytes,
    decode_blob,
    encode_blob,
    parse_certificate,
)
from kms_client import KmsHmacClient
from mapping_store import MappingStore, rotate_key

DEFAULT_VALIDITY_DAYS = 180  # "e.g. 6 months" — Security_Design_Notes.txt §2


class IssuanceNotAllowed(Exception):
    """Raised when issuance is attempted without a reviewed scoring record
    (DESIGN.md §4.5) — a stolen Staff credential alone must not be able to
    mint a certificate."""


def issue_certificate(
    kms: KmsHmacClient,
    store: MappingStore,
    company_id: str,
    credibility_level: str,
    lei: str,
    has_reviewed_scoring_record: Callable[[str], bool],
    validity_days: int = DEFAULT_VALIDITY_DAYS,
) -> dict:
    """Issue a brand-new certificate for a company, rotating its key.

    `has_reviewed_scoring_record` is injected rather than hardcoded so this
    function doesn't need to know about S3/the scoring bucket directly —
    wire it to data_storage scoring bucket lookup in the real
    Lambda. This is the DESIGN.md §4.5 guard: issuance must fail closed if
    no reviewed record exists, regardless of who is calling.
    """
    if not has_reviewed_scoring_record(company_id):
        raise IssuanceNotAllowed(company_id)

    issue_date = date.today()
    expiry_date = issue_date + timedelta(days=validity_days)

    key_id = rotate_key(
        store, kms, company_id, lei, issue_date.isoformat(), expiry_date.isoformat()
    )

    cert_bytes = build_certificate_bytes(
        company_id, credibility_level, issue_date, expiry_date
    )
    tag = kms.generate_mac(key_id, cert_bytes)

    return encode_blob(cert_bytes, tag)


def verify_certificate(kms: KmsHmacClient, store: MappingStore, blob: dict) -> bool:
    """Verify a certificate presented by a bank (DESIGN.md §6).

    Returns True/False only — never raises for "invalid", and never
    changes any state (DESIGN.md §4.2, §4.7): a failed verification must
    be indistinguishable from tampered / expired / never-existed, and must
    never disable or otherwise touch the company's key.

    Rate limiting per bank credential (DESIGN.md §4.2, §4.6) happens in
    the API Gateway / Lambda authorizer layer, one level above this
    function — this function assumes the caller has already been
    authenticated and throttled.
    """
    try:
        cert_bytes, tag = decode_blob(blob)
        fields = parse_certificate(cert_bytes)
    except CertificateFormatError:
        return False

    try:
        expiry = date.fromisoformat(fields.expiry_date)
        if expiry < date.today():
            return False
    except ValueError:
        return False

    key_id = store.get_active_key_id(fields.company_id)
    if key_id is None:
        return False  # no active key: never issued, expired, or revoked

    return kms.verify_mac(key_id, cert_bytes, tag)
