"""Single source of truth for AWS resource names (Credit Rating Certificate)."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent

S3_KINDS = ("uploads", "scoring", "results", "bank")
DYNAMODB_KINDS = ("mapping", "applications")


def s3_bucket(kind: str, env: str, account: str) -> str:
    """Globally unique S3 bucket name (env + account suffix)."""
    return f"credit-cert-{kind}-{env}-{account}"


def s3_buckets(env: str, account: str) -> dict[str, str]:
    return {kind: s3_bucket(kind, env, account) for kind in S3_KINDS}


def dynamodb_table(kind: str, env: str) -> str:
    """Account-scoped DynamoDB table name."""
    return f"credit-cert-{kind}-{env}"


def storage_state_path(env: str) -> Path:
    return ROOT / f"storage-state-{env}.json"
