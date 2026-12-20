"""
Thin KMS wrapper for HMAC operations (DESIGN.md §3, §8).

Isolated here so:
  - issuance/verify Lambdas don't call boto3 KMS directly (easier to test
    and to swap in a local fake for unit tests without AWS credentials).
  - the constant-time comparison rule (DESIGN.md §3) is enforced in one
    place: KMS VerifyMac does this natively, so we always prefer it over
    doing our own comparison in application code.

MAC algorithm: HMAC_SHA_256, matching hmac.compare_digest()'s use of
SHA-256-strength comparison and being the most widely supported KMS MAC spec.
"""

import boto3
from botocore.exceptions import BotoCoreError, ClientError

MAC_ALGORITHM = "HMAC_SHA_256"


class KmsHmacClient:
    def __init__(self, region_name: str | None = None):
        self._kms = boto3.client("kms", region_name=region_name)

    def create_company_key(self, company_id: str) -> str:
        """Create a new KMS HMAC key for a company. Returns the key id.

        Called only by the issuance Lambda during rotation (DESIGN.md §4.4).
        The old key must be disabled separately — see rotate_key() in
        mapping_store.py, which sequences create -> update mapping -> disable
        in the order DESIGN.md §4.4 requires.
        """
        resp = self._kms.create_key(
            KeyUsage="GENERATE_VERIFY_MAC",
            KeySpec="HMAC_256",
            Description=f"Credit cert HMAC key for company {company_id}",
            Tags=[
                {"TagKey": "company_id", "TagValue": company_id},
                {"TagKey": "project", "TagValue": "credit-cert"},
            ],
        )
        key_id = resp["KeyMetadata"]["KeyId"]
        alias_name = f"alias/credit-cert-{company_id}"
        try:
            self._kms.create_alias(AliasName=alias_name, TargetKeyId=key_id)
        except ClientError as e:
            if e.response["Error"]["Code"] != "AlreadyExistsException":
                raise
            self._kms.update_alias(AliasName=alias_name, TargetKeyId=key_id)
        return key_id

    def generate_mac(self, key_id: str, message: bytes) -> bytes:
        """tag = HMAC_k(message). Only the issuance Lambda should call this
        (DESIGN.md §2 — kms:GenerateMac is Staff-issuance Lambda ONLY)."""
        resp = self._kms.generate_mac(
            KeyId=key_id, Message=message, MacAlgorithm=MAC_ALGORITHM
        )
        return resp["Mac"]

    def verify_mac(self, key_id: str, message: bytes, mac: bytes) -> bool:
        """Constant-time verification, delegated entirely to KMS
        (DESIGN.md §3). Returns False on ANY failure — disabled key, bad
        mac, wrong key — never raises for a "just doesn't verify" case, so
        callers can't accidentally distinguish failure reasons
        (DESIGN.md §7: failed verification must be opaque)."""
        try:
            resp = self._kms.verify_mac(
                KeyId=key_id, Message=message, MacAlgorithm=MAC_ALGORITHM, Mac=mac
            )
            return resp["MacValid"]
        except (self._kms.exceptions.ClientError, BotoCoreError):
            # Includes: key disabled/not found (expired or never existed),
            # KMSInvalidMacException (tampered), and transient/network errors
            # (BotoCoreError). All treated identically — a failed verification
            # must stay opaque (DESIGN.md §7) and never surface as a 5xx.
            return False

    def disable_key(self, key_id: str) -> None:
        """Revoke/expire a key. Called ONLY by the expiry Lambda, and by the
        issuance Lambda during rotation AFTER the new mapping is active
        (DESIGN.md §4.4). NEVER call this in response to a failed
        verification (DESIGN.md §4.2) — that is the DoS the team identified."""
        self._kms.disable_key(KeyId=key_id)

    def schedule_key_deletion(self, key_id: str, pending_days: int = 7) -> str:
        """Schedule actual KMS key deletion after a 7-30 day waiting period.

        Disable is instant (key can no longer be used for verify/mac), but
        the key object sticks around in disabled state. ScheduleKeyDeletion
        queues the underlying key material for permanent deletion — the
        minimum AWS-enforced waiting period is 7 days.

        Called by expiry_lambda AFTER disable_key, so the key is both
        instantly revoked AND queued for true cleanup. Once deleted, the
        key cannot be recovered (one-way door).

        Returns the scheduled deletion date in ISO format.
        """
        resp = self._kms.schedule_key_deletion(
            KeyId=key_id, PendingWindowInDays=pending_days
        )
        return resp["DeletionDate"].isoformat()
