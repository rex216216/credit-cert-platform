"""
Clean up test data — clears DynamoDB items, S3 objects, and disables KMS keys
created during testing. Keeps all infrastructure (tables, buckets, Lambdas,
Cognito users) so you can re-demo from a clean state.

    python cleanup.py --env dev

What it does:
  - Deletes all rows in credit-cert-applications-{env} and credit-cert-mapping-{env}
  - Empties the uploads, scoring, and results buckets (all versions)
  - Disables every KMS HMAC key created by the system (alias/credit-cert-*)

It does NOT touch: Cognito users, Lambda functions, API Gateway, DynamoDB tables,
or S3 buckets themselves. Re-run provision_storage.py / provision_workflow.py
only if you want to recreate infrastructure.
"""

import argparse
import sys

import boto3

from project_env import load_project_env
from resource_names import dynamodb_table, s3_buckets


def empty_table(table):
    # Build the key schema from the table description
    desc = table.meta.client.describe_table(TableName=table.name)["Table"]
    key_attrs = [k["AttributeName"] for k in desc["KeySchema"]
                 if k["KeyType"] in ("HASH", "RANGE")]

    count = 0
    start = None
    while True:
        kwargs = {}
        if start:
            kwargs["ExclusiveStartKey"] = start
        resp = table.scan(**kwargs)
        for item in resp.get("Items", []):
            table.delete_item(Key={k: item[k] for k in key_attrs})
            count += 1
        start = resp.get("LastEvaluatedKey")
        if not start:
            break
    print(f"  deleted {count} items from {table.name}")


def empty_bucket(s3, name):
    paginator = s3.get_paginator("list_object_versions")
    total = 0
    for page in paginator.paginate(Bucket=name):
        objs = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in (page.get("Versions", []) + page.get("DeleteMarkers", []))
        ]
        if objs:
            # delete_objects accepts at most 1000 per call
            for i in range(0, len(objs), 1000):
                s3.delete_objects(Bucket=name, Delete={"Objects": objs[i:i+1000]})
            total += len(objs)
    print(f"  deleted {total} object versions from {name}")


def disable_kms_keys(kms):
    aliases = kms.list_aliases().get("Aliases", [])
    n = 0
    for a in aliases:
        if a["AliasName"].startswith("alias/credit-cert-") and a.get("TargetKeyId"):
            try:
                meta = kms.describe_key(KeyId=a["TargetKeyId"])["KeyMetadata"]
                if meta.get("Enabled"):
                    kms.disable_key(KeyId=a["TargetKeyId"])
                    print(f"  disabled KMS key {a['TargetKeyId']} ({a['AliasName']})")
                    n += 1
            except Exception as e:
                print(f"  [skip] {a['AliasName']}: {e}")
    if n == 0:
        print("  no enabled credit-cert KMS keys found")


def _resolve_account(override: str | None) -> str:
    if override:
        return override
    load_project_env()
    import os
    account = os.environ.get("AWS_ACCOUNT_ID")
    if account:
        return account
    return boto3.client("sts").get_caller_identity()["Account"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env", default="dev")
    parser.add_argument("--region", default="us-east-1")
    parser.add_argument("--account", default=None,
                        help="AWS account id (from .env AWS_ACCOUNT_ID or STS if omitted)")
    args = parser.parse_args()

    account = _resolve_account(args.account)
    ddb = boto3.resource("dynamodb", region_name=args.region)
    s3 = boto3.client("s3", region_name=args.region)
    kms = boto3.client("kms", region_name=args.region)

    print(f"== DynamoDB tables")
    for t in (dynamodb_table("applications", args.env),
              dynamodb_table("mapping", args.env)):
        try:
            empty_table(ddb.Table(t))
        except Exception as e:
            print(f"  [skip] {t}: {e}")

    print(f"\n== S3 buckets")
    for b in s3_buckets(args.env, account).values():
        try:
            empty_bucket(s3, b)
        except Exception as e:
            print(f"  [skip] {b}: {e}")

    print(f"\n== KMS keys")
    disable_kms_keys(kms)

    print(f"\nDone. Data cleared. Cognito users and infrastructure are untouched.")
    print(f"To re-demo: run demo_seed.py, then log in as sme@test.com and start fresh.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
