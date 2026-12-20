"""
Certificate format logic (DESIGN.md §3, §4.1, §4.3) — pure Python, no AWS.

A certificate is built EXACTLY ONCE as bytes and from then on is treated as
an opaque blob. All transport uses base64 so no JSON parser in the chain
can re-serialize (and thus corrupt) the signed bytes.

The HMAC always covers the raw bytes returned by build_certificate_bytes();
verification always operates on the raw bytes obtained from decode_blob().
Never re-serialize a parsed dict and MAC/verify that — it is the exact bug
DESIGN.md §4.3 exists to prevent.
"""

import base64
import json
import secrets
from dataclasses import dataclass
from datetime import date


class CertificateFormatError(Exception):
    """Raised when a presented certificate blob is not even parseable.

    Deliberately carries no detail about WHICH check failed — a failed
    verification must be opaque to the caller (DESIGN.md §7).
    """


@dataclass(frozen=True)
class CertificateFields:
    company_id: str
    credibility_level: str
    issue_date: str    # ISO 8601, e.g. "2026-07-16"
    expiry_date: str
    nonce: str         # 128-bit random hex, set at issuance


def build_certificate_bytes(
    company_id: str,
    credibility_level: str,
    issue_date: date,
    expiry_date: date,
) -> bytes:
    """Serialize a new certificate to its canonical bytes, exactly once.

    The 128-bit nonce (DESIGN.md §4.1) makes the certificate unguessable
    even to an attacker holding a stolen tag: without it the only unknown
    field is the credibility level (a handful of values).
    """
    cert = {
        "companyID": company_id,
        "credibilityLevel": credibility_level,
        "issueDate": issue_date.isoformat(),
        "expiryDate": expiry_date.isoformat(),
        "nonce": secrets.token_hex(16),  # 128 bits
    }
    return json.dumps(cert, separators=(",", ":"), sort_keys=True).encode("utf-8")


def encode_blob(cert_bytes: bytes, tag: bytes) -> dict:
    """Wrap signed bytes + tag for transport (DESIGN.md §4.3 Option A)."""
    return {
        "certificate": base64.b64encode(cert_bytes).decode("ascii"),
        "tag": base64.b64encode(tag).decode("ascii"),
    }


def decode_blob(blob: dict) -> tuple[bytes, bytes]:
    """Unwrap a transported blob back to (raw_cert_bytes, tag).

    The returned cert bytes are what the MAC must be verified against.
    """
    try:
        cert_bytes = base64.b64decode(blob["certificate"], validate=True)
        tag = base64.b64decode(blob["tag"], validate=True)
    except (KeyError, TypeError, ValueError) as exc:
        raise CertificateFormatError() from exc
    return cert_bytes, tag


def parse_certificate(cert_bytes: bytes) -> CertificateFields:
    """Parse raw certificate bytes to read its fields.

    Used AFTER decode_blob to learn which company's key to use and to check
    expiry. Parsing never feeds back into MAC computation.
    """
    try:
        data = json.loads(cert_bytes.decode("utf-8"))
        return CertificateFields(
            company_id=data["companyID"],
            credibility_level=data["credibilityLevel"],
            issue_date=data["issueDate"],
            expiry_date=data["expiryDate"],
            nonce=data["nonce"],
        )
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError) as exc:
        raise CertificateFormatError() from exc
