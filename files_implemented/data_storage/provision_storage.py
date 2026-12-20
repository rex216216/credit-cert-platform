"""
Data Storage provisioning script..

Creates the storage resources this project needs, with security settings baked
in from day one (see DESIGN.md §2, §4.4, §8):

  - 2 S3 buckets:
      * uploads bucket   — SME trade documents, one prefix (folder) per company
      * scoring bucket   — Staff review/scoring records
    (We do NOT create a "certificates" bucket: DESIGN.md §1 says we never
    store issued certificates — the company keeps its own copy. If the team
    decides otherwise later, add a third bucket here with the same settings.)

  - 1 DynamoDB table: the company -> key mapping table from DESIGN.md §4.4.
    This table is security-critical (whoever writes it controls which KMS
    key verifies a company's certs) so it gets its own tight IAM story later
    in IAM policies — this script only creates it with
    encryption on.

Run once to stand up the storage resources:

    python provision_storage.py --env dev

This is a plain boto3 script, not IaC — the team hasn't picked Terraform vs
SAM yet. Once they do, translate the settings below 1:1 into the template;
nothing here is boto3-specific except the API calls.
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

# ---------------------------------------------------------------------------
# Config — adjust to your AWS account / region.
# ---------------------------------------------------------------------------

REGION = "us-east-1"


# ---------------------------------------------------------------------------
# S3: encryption at rest, block public access, deny non-TLS, versioning.
# ---------------------------------------------------------------------------


def create_secure_bucket(s3, bucket_name: str, region: str):
    """Create an S3 bucket with the security baseline for this project:

    - Encryption at rest (SSE-S3, AES256). Switch to SSE-KMS with a CMK if
      the team wants to log key usage / control who can decrypt via KMS
      policy instead of only S3 bucket policy (worth documenting as an operator
      trade-off in audit output).
    - Block ALL public access — these buckets hold trade documents and
      review records, never meant to be public.
    - Versioning ON — protects against accidental overwrite/delete, and
      gives you an audit trail of document changes (pairs well with
      CloudTrail from DESIGN.md §8).
    - Bucket policy: deny any request that isn't over TLS (aws:SecureTransport).
      This is "encryption in transit" — pairs with encryption at rest to
      cover both halves of "Data Security."
    """
    try:
        if region == "us-east-1":
            s3.create_bucket(Bucket=bucket_name)
        else:
            s3.create_bucket(
                Bucket=bucket_name,
                CreateBucketConfiguration={"LocationConstraint": region},
            )
        print(f"[created] {bucket_name}")
    except ClientError as e:
        if e.response["Error"]["Code"] in ("BucketAlreadyOwnedByYou",):
            print(f"[exists]  {bucket_name}")
        else:
            raise

    # Block public access (all four settings — belt and suspenders).
    s3.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )

    # Encryption at rest, enforced as the bucket default.
    s3.put_bucket_encryption(
        Bucket=bucket_name,
        ServerSideEncryptionConfiguration={
            "Rules": [
                {
                    "ApplyServerSideEncryptionByDefault": {
                        "SSEAlgorithm": "AES256"
                    },
                    "BucketKeyEnabled": True,
                }
            ]
        },
    )

    # Versioning.
    s3.put_bucket_versioning(
        Bucket=bucket_name,
        VersioningConfiguration={"Status": "Enabled"},
    )

    # Deny non-TLS requests (encryption in transit).
    deny_insecure_transport_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DenyInsecureTransport",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": [
                    f"arn:aws:s3:::{bucket_name}",
                    f"arn:aws:s3:::{bucket_name}/*",
                ],
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            }
        ],
    }
    s3.put_bucket_policy(
        Bucket=bucket_name, Policy=json.dumps(deny_insecure_transport_policy)
    )
    print(f"          -> public access blocked, SSE-S3 on, versioning on, TLS-only")


# ---------------------------------------------------------------------------
# Data isolation convention: one prefix per company inside the uploads bucket.
# ---------------------------------------------------------------------------
#
# We do NOT create per-company prefixes here (that happens naturally the
# first time an SME uploads a file to f"{company_id}/..."). What matters for
# What matters for operators is the IAM Condition that enforces isolation. IAM owns the
# policy JSON; here is the shape so Data Storage and IAM agree on the convention:
#
#   Object key layout:   {company_id}/{filename}
#
#   Example IAM Condition restricting an SME to their own prefix:
#
#   {
#     "Effect": "Allow",
#     "Action": ["s3:PutObject", "s3:GetObject"],
#     "Resource": "arn:aws:s3:::credit-cert-uploads-dev/${aws:PrincipalTag/company_id}/*"
#   }
#
# i.e. the SME's IAM principal must carry a `company_id` tag set at
# registration time, and every object key is prefixed with that same id.


# ---------------------------------------------------------------------------
# DynamoDB: company -> key mapping table (DESIGN.md §4.4).
# ---------------------------------------------------------------------------


def create_mapping_table(ddb, table_name: str):
    """Create the security-critical company -> key mapping table.

    Attributes (per DESIGN.md §4.4 and §8):
      company_id   (partition key, string)
      key_id       (current KMS key id for this company)
      lei          (Legal Entity Identifier, §5)
      issue_date
      expiry_date
      status       ("active" | "expired" | "revoked")

    DynamoDB encrypts at rest by default (AWS-owned key); we request the
    AWS-managed KMS key explicitly here so encryption at rest is a deliberate
    operator choice, not an accident of defaults. Point-in-time recovery
    is turned on too — it's the DynamoDB equivalent of S3 versioning and
    costs nothing to enable.
    """
    try:
        ddb.create_table(
            TableName=table_name,
            AttributeDefinitions=[
                {"AttributeName": "company_id", "AttributeType": "S"},
            ],
            KeySchema=[
                {"AttributeName": "company_id", "KeyType": "HASH"},
            ],
            BillingMode="PAY_PER_REQUEST",
            SSESpecification={
                "Enabled": True,
                "SSEType": "KMS",
                "KMSMasterKeyId": "alias/aws/dynamodb",
            },
        )
        print(f"[created] DynamoDB table {table_name}")
        waiter = ddb.get_waiter("table_exists")
        waiter.wait(TableName=table_name)
    except ClientError as e:
        if e.response["Error"]["Code"] == "ResourceInUseException":
            print(f"[exists]  DynamoDB table {table_name}")
        else:
            raise

    import time
    for attempt in range(5):
        try:
            ddb.update_continuous_backups(
                TableName=table_name,
                PointInTimeRecoverySpecification={"PointInTimeRecoveryEnabled": True},
            )
            print(f"          -> SSE-KMS on, point-in-time recovery on")
            return
        except ddb.exceptions.ContinuousBackupsUnavailableException:
            if attempt == 4:
                raise
            time.sleep(3 * (attempt + 1))


def create_results_bucket(s3, bucket_name: str, region: str):
    """Results bucket with 48-hour lifecycle expiry (matches presigned URL window)."""
    create_secure_bucket(s3, bucket_name, region)
    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket_name,
        LifecycleConfiguration={
            "Rules": [{
                "ID": "expire-result-zips",
                "Status": "Enabled",
                "Filter": {"Prefix": ""},
                "Expiration": {"Days": 2},
                "NoncurrentVersionExpiration": {"NoncurrentDays": 1},
            }]
        },
    )
    print(f"          -> 48-hour lifecycle expiry on")


def create_applications_table(ddb, table_name: str):
    """Application state machine table (DESIGN.md §3).

    Partition key: application_id (string)
    Attributes: company_id, status, created_at, updated_at, employee_id,
                reviewer_id, presigned_url, presigned_expiry
    """
    try:
        ddb.create_table(
            TableName=table_name,
            AttributeDefinitions=[
                {"AttributeName": "application_id", "AttributeType": "S"},
                {"AttributeName": "company_id",     "AttributeType": "S"},
            ],
            KeySchema=[
                {"AttributeName": "application_id", "KeyType": "HASH"},
            ],
            GlobalSecondaryIndexes=[{
                "IndexName": "company_id-index",
                "KeySchema": [{"AttributeName": "company_id", "KeyType": "HASH"}],
                "Projection": {"ProjectionType": "ALL"},
            }],
            BillingMode="PAY_PER_REQUEST",
            SSESpecification={
                "Enabled": True,
                "SSEType": "KMS",
                "KMSMasterKeyId": "alias/aws/dynamodb",
            },
        )
        print(f"[created] DynamoDB table {table_name}")
        ddb.get_waiter("table_exists").wait(TableName=table_name)
    except ddb.exceptions.ResourceInUseException:
        print(f"[exists]  DynamoDB table {table_name}")

    # PITR enable can flake right after table creation ("Backups are being
    # enabled for the table"). Retry a few times with backoff.
    import time
    for attempt in range(5):
        try:
            ddb.update_continuous_backups(
                TableName=table_name,
                PointInTimeRecoverySpecification={"PointInTimeRecoveryEnabled": True},
            )
            print(f"          -> SSE-KMS on, point-in-time recovery on")
            return
        except ddb.exceptions.ContinuousBackupsUnavailableException:
            if attempt == 4:
                raise
            time.sleep(3 * (attempt + 1))





def _resolve_account(session, override: str | None) -> str:
    if override:
        return override
    load_project_env()
    import os
    account = os.environ.get("AWS_ACCOUNT_ID")
    if account:
        return account
    return session.client("sts").get_caller_identity()["Account"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env", default="dev", help="environment suffix, e.g. dev/staging")
    parser.add_argument("--region", default=REGION)
    parser.add_argument("--account", default=None,
                        help="AWS account id (from .env AWS_ACCOUNT_ID or STS if omitted)")
    args = parser.parse_args()

    session = boto3.session.Session(region_name=args.region)
    account = _resolve_account(session, args.account)
    s3 = session.client("s3")
    ddb = session.client("dynamodb")

    names = s3_buckets(args.env, account)
    table_name = dynamodb_table("mapping", args.env)
    app_table_name = dynamodb_table("applications", args.env)

    print(f"Region: {args.region}  Account: {account}\n")

    for label, name in names.items():
        print(f"-- S3 bucket [{label}]: {name}")
        if label == "results":
            create_results_bucket(s3, name, args.region)
        else:
            create_secure_bucket(s3, name, args.region)
        print()

    print(f"-- DynamoDB table: {table_name}")
    create_mapping_table(ddb, table_name)
    print()

    print(f"-- DynamoDB table: {app_table_name}")
    create_applications_table(ddb, app_table_name)

    state = {
        "env": args.env,
        "account_id": account,
        "uploads_bucket": names["uploads"],
        "scoring_bucket": names["scoring"],
        "results_bucket": names["results"],
        "bank_bucket": names["bank"],
        "mapping_table": table_name,
        "applications_table": app_table_name,
    }
    state_path = storage_state_path(args.env)
    state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")
    print(f"\n[state]   wrote {state_path}")

    print("\nDone. Resources created:")
    for label, name in names.items():
        print(f"  S3    {label:8s} {name}")
    print(f"  DynamoDB          {table_name}")
    print(f"  DynamoDB          {app_table_name}")


if __name__ == "__main__":
    sys.exit(main())
