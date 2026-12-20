"""
Expiry Lambda (DESIGN.md §4, §8) — run on an EventBridge schedule (e.g.
daily). For KMS keys whose expiry_date has passed:
  1. Disable the key (instant revoke — key can no longer be used).
  2. Schedule deletion (7-day AWS-mandated waiting period, then permanent).
  3. Flip mapping-table status to "expired".

Disable-first gives us instant revocation; the scheduled deletion is true
cleanup so disabled keys don't accumulate at ~$1/month each.

This is the ONLY place besides rotate_key() that may call disable_key().
It must never be triggered by verification failures (DESIGN.md §4.2).
"""

from datetime import date

import boto3

from kms_client import KmsHmacClient
from mapping_store import MappingStore


def _scan_expired_active_items(table, today_iso: str):
    """Yield mapping-table items that are still 'active' but past
    expiry_date. Paginates via LastEvaluatedKey so a large mapping table
    is fully scanned."""
    items = []
    start = None
    while True:
        kwargs = {
            "FilterExpression": "#s = :active AND expiry_date <= :today",
            "ExpressionAttributeNames": {"#s": "status"},
            "ExpressionAttributeValues": {":active": "active", ":today": today_iso},
        }
        if start:
            kwargs["ExclusiveStartKey"] = start
        resp = table.scan(**kwargs)
        items.extend(resp.get("Items", []))
        start = resp.get("LastEvaluatedKey")
        if not start:
            break
    return items


def run_expiry_sweep(table_name: str, region_name: str | None = None) -> int:
    """Disable + schedule deletion for every expired-but-still-active key.

    Returns count processed.
    """
    ddb = boto3.resource("dynamodb", region_name=region_name)
    table = ddb.Table(table_name)
    kms = KmsHmacClient(region_name=region_name)
    store = MappingStore(table_name, region_name=region_name)

    today_iso = date.today().isoformat()
    count = 0
    for item in _scan_expired_active_items(table, today_iso):
        key_id = item["key_id"]
        kms.disable_key(key_id)
        try:
            kms.schedule_key_deletion(key_id, pending_days=7)
        except Exception:
            # Best-effort: the disable already accomplishes the security
            # goal. Re-scheduling deletion on a key already pending deletion
            # raises an error; swallow and continue.
            pass
        store.mark_status(item["company_id"], "expired")
        count += 1

    return count


def lambda_handler(event, context):
    import os

    table_name = os.environ["MAPPING_TABLE_NAME"]
    processed = run_expiry_sweep(table_name)
    return {"expired_count": processed}
