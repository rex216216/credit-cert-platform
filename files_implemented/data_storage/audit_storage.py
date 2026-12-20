"""
Storage security audit script..

Companion to provision_storage.py: instead of *setting* the security
controls, this script *verifies* they are in effect and prints PASS/FAIL
for each. Run it after provisioning (and again before the demo) and use
the output in CI or operator runbooks as proof that the controls are real, not
just claimed.

    python audit_storage.py --env dev

Checks per S3 bucket:
  1. Public access fully blocked (all 4 settings)
  2. Default encryption at rest enabled
  3. Versioning enabled
  4. Bucket policy denies non-TLS (aws:SecureTransport) access

Checks for the DynamoDB mapping table:
  5. Encryption at rest with KMS
  6. Point-in-time recovery enabled

Exit code is 0 only if every check passes, so this can later run in CI
 as a scheduled guardrail against config drift.
"""

import argparse
import json
import sys
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from project_env import load_project_env
from resource_names import dynamodb_table, s3_buckets, storage_state_path

REGION = "us-east-1"

results = []


def check(name: str, ok: bool, detail: str = ""):
    status = "PASS" if ok else "FAIL"
    results.append(ok)
    print(f"  [{status}] {name}" + (f" — {detail}" if detail else ""))


# ---------------------------------------------------------------------------
# S3 checks
# ---------------------------------------------------------------------------


def audit_bucket(s3, bucket: str):
    print(f"\n== S3 bucket: {bucket}")

    # 1. Public access block
    try:
        cfg = s3.get_public_access_block(Bucket=bucket)[
            "PublicAccessBlockConfiguration"
        ]
        all_blocked = all(cfg.values()) and len(cfg) == 4
        check("public access fully blocked", all_blocked, str(cfg))
    except ClientError:
        check("public access fully blocked", False, "no PublicAccessBlock config at all")

    # 2. Default encryption
    try:
        enc = s3.get_bucket_encryption(Bucket=bucket)
        rules = enc["ServerSideEncryptionConfiguration"]["Rules"]
        algo = rules[0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]
        check("encryption at rest (default SSE)", True, f"algorithm={algo}")
    except ClientError:
        check("encryption at rest (default SSE)", False, "no default encryption")

    # 3. Versioning
    ver = s3.get_bucket_versioning(Bucket=bucket)
    check(
        "versioning enabled",
        ver.get("Status") == "Enabled",
        f"status={ver.get('Status', 'Disabled')}",
    )

    # 4. TLS-only bucket policy
    try:
        pol = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
        has_tls_deny = any(
            stmt.get("Effect") == "Deny"
            and stmt.get("Condition", {}).get("Bool", {}).get("aws:SecureTransport")
            == "false"
            for stmt in pol.get("Statement", [])
        )
        check("bucket policy denies non-TLS access", has_tls_deny)
    except ClientError:
        check("bucket policy denies non-TLS access", False, "no bucket policy")


def audit_results_bucket(s3, bucket: str):
    audit_bucket(s3, bucket)
    print(f"  Checking 48-hour lifecycle expiry...")
    try:
        lc = s3.get_bucket_lifecycle_configuration(Bucket=bucket)
        has_expiry = any(
            r.get("Status") == "Enabled" and r.get("Expiration", {}).get("Days") == 2
            for r in lc.get("Rules", [])
        )
        check("48-hour lifecycle expiry rule", has_expiry)
    except ClientError:
        check("48-hour lifecycle expiry rule", False, "no lifecycle configuration")





def audit_table(ddb, table: str):
    print(f"\n== DynamoDB table: {table}")

    try:
        desc = ddb.describe_table(TableName=table)["Table"]
    except ClientError:
        check("table exists", False)
        return

    sse = desc.get("SSEDescription", {})
    check(
        "encryption at rest with KMS",
        sse.get("Status") == "ENABLED" and sse.get("SSEType") == "KMS",
        f"status={sse.get('Status')}, type={sse.get('SSEType')}",
    )

    backups = ddb.describe_continuous_backups(TableName=table)[
        "ContinuousBackupsDescription"
    ]
    pitr = backups["PointInTimeRecoveryDescription"]["PointInTimeRecoveryStatus"]
    check("point-in-time recovery enabled", pitr == "ENABLED", f"status={pitr}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def _resolve_account(session, env: str, override: str | None) -> str:
    if override:
        return override
    state_path = storage_state_path(env)
    if state_path.exists():
        data = json.loads(state_path.read_text(encoding="utf-8"))
        if data.get("account_id"):
            return str(data["account_id"])
    load_project_env()
    import os
    account = os.environ.get("AWS_ACCOUNT_ID")
    if account:
        return account
    return session.client("sts").get_caller_identity()["Account"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env", default="dev")
    parser.add_argument("--region", default=REGION)
    parser.add_argument("--account", default=None,
                        help="AWS account id (from storage-state, .env, or STS if omitted)")
    args = parser.parse_args()

    session = boto3.session.Session(region_name=args.region)
    account = _resolve_account(session, args.env, args.account)
    s3 = session.client("s3")
    ddb = session.client("dynamodb")

    print(f"Account: {account}  Env: {args.env}\n")

    buckets = s3_buckets(args.env, account)
    for kind in ("uploads", "scoring", "bank"):
        audit_bucket(s3, buckets[kind])

    audit_results_bucket(s3, buckets["results"])

    audit_table(ddb, dynamodb_table("mapping", args.env))
    audit_table(ddb, dynamodb_table("applications", args.env))

    passed = sum(results)
    total = len(results)
    print(f"\n{passed}/{total} checks passed.")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
