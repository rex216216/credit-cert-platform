"""
Company -> key mapping store (DESIGN.md §4.4) — the security-critical table
that says which KMS key currently verifies a company's certificate.

Table: credit-cert-mapping-{env} (created by data_storage/provision_storage.py)
  company_id   (partition key)
  key_id       current KMS key id
  status       "active" | "expired" | "revoked"
  issue_date, expiry_date, lei

Write access to this table must be locked to the issuance Lambda only
(DESIGN.md §4.4) — enforce that in IAM, not here.
"""

import boto3
from botocore.exceptions import ClientError

from kms_client import KmsHmacClient


class MappingStore:
    def __init__(self, table_name: str, region_name: str | None = None):
        self._table = boto3.resource("dynamodb", region_name=region_name).Table(
            table_name
        )

    def get_active_key_id(self, company_id: str) -> str | None:
        """Look up the current key for a company, or None if no active
        mapping exists (never issued, or expired/revoked)."""
        resp = self._table.get_item(Key={"company_id": company_id})
        item = resp.get("Item")
        if not item or item.get("status") != "active":
            return None
        return item["key_id"]

    def put_new_mapping(
        self,
        company_id: str,
        key_id: str,
        lei: str,
        issue_date: str,
        expiry_date: str,
    ) -> None:
        """Activate a new key mapping for a company (overwrites any
        previous item — DynamoDB put_item is a full replace by design,
        which matches "one valid certificate per company at a time"
        DESIGN.md §3)."""
        self._table.put_item(
            Item={
                "company_id": company_id,
                "key_id": key_id,
                "lei": lei,
                "issue_date": issue_date,
                "expiry_date": expiry_date,
                "status": "active",
            }
        )

    def mark_status(self, company_id: str, status: str) -> None:
        """Used by the expiry Lambda to flip status to 'expired' after
        disabling the key, and available for 'revoked' if the team adds a
        manual-revoke path later."""
        self._table.update_item(
            Key={"company_id": company_id},
            UpdateExpression="SET #s = :s",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={":s": status},
        )


def rotate_key(
    store: MappingStore,
    kms: KmsHmacClient,
    company_id: str,
    lei: str,
    issue_date: str,
    expiry_date: str,
) -> str:
    """Issue a new key for a company and retire the old one, in the exact
    order DESIGN.md §4.4 requires:

      1. Create the NEW key first.
      2. Activate the NEW mapping (old cert can no longer verify from this
         point on — get_active_key_id() will only ever return the new
         key_id for this company).
      3. ONLY THEN disable the OLD key.

    This ordering means there is never a window where two keys both
    verify as "active" for one company (the bug DESIGN.md §4.4 warns
    about), because activating the new mapping is a single atomic
    put_item that immediately supersedes the old one. Disabling the old
    key afterward is just cleanup — the mapping table is what the verify
    path actually trusts. Returns the new key_id.
    """
    old_key_id = store.get_active_key_id(company_id)

    new_key_id = kms.create_company_key(company_id)
    store.put_new_mapping(company_id, new_key_id, lei, issue_date, expiry_date)

    if old_key_id:
        kms.disable_key(old_key_id)

    return new_key_id
