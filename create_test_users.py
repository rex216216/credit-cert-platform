"""
Create Cognito test users for each role (boto3 — no AWS CLI required).

    python create_test_users.py
    python create_test_users.py --env dev --pool-id us-east-1_xxxxx
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

from project_env import load_project_env

ROOT = Path(__file__).resolve().parent
DEFAULT_PASSWORD = "Demo123!"

USERS = [
    ("sme@test.com", "SME"),
    ("employee@test.com", "Employee"),
    ("reviewer@test.com", "Reviewer"),
    ("bank@test.com", "Bank"),
]


def _load_pool_id(env: str, pool_id: str | None) -> str:
    if pool_id:
        return pool_id
    state_path = ROOT / f"cognito-state-{env}.json"
    if not state_path.exists():
        print(
            f"[error] Pool ID required. Pass --pool-id or run provision_cognito.py "
            f"(writes {state_path.name}).",
            file=sys.stderr,
        )
        sys.exit(1)
    state = json.loads(state_path.read_text(encoding="utf-8"))
    pid = state.get("pool_id")
    if not pid:
        print(f"[error] {state_path} missing pool_id", file=sys.stderr)
        sys.exit(1)
    print(f"Using Pool ID from {state_path.name}: {pid}")
    return pid


def _ensure_user(cognito, pool_id: str, username: str, temp_password: str) -> None:
    try:
        cognito.admin_create_user(
            UserPoolId=pool_id,
            Username=username,
            UserAttributes=[
                {"Name": "email", "Value": username},
                {"Name": "email_verified", "Value": "true"},
            ],
            TemporaryPassword=temp_password,
            MessageAction="SUPPRESS",
        )
        print(f"  [created] {username}")
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code == "UsernameExistsException":
            print(f"  [exists]  {username}")
        else:
            raise


def _set_password(cognito, pool_id: str, username: str, password: str) -> None:
    cognito.admin_set_user_password(
        UserPoolId=pool_id,
        Username=username,
        Password=password,
        Permanent=True,
    )


def _add_to_group(cognito, pool_id: str, username: str, group: str) -> None:
    cognito.admin_add_user_to_group(
        UserPoolId=pool_id,
        Username=username,
        GroupName=group,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Create Cognito demo users")
    parser.add_argument("--env", default="dev", help="Environment suffix (default: dev)")
    parser.add_argument("--pool-id", default=None, help="Cognito User Pool ID")
    parser.add_argument(
        "--password",
        default=DEFAULT_PASSWORD,
        help=f"Permanent password (default: {DEFAULT_PASSWORD})",
    )
    args = parser.parse_args()

    load_project_env()
    region = __import__("os").environ.get("AWS_DEFAULT_REGION", "us-east-1")
    pool_id = _load_pool_id(args.env, args.pool_id)
    cognito = boto3.client("cognito-idp", region_name=region)

    for username, group in USERS:
        print(f"Creating {username} -> {group}...")
        _ensure_user(cognito, pool_id, username, args.password)
        _set_password(cognito, pool_id, username, args.password)
        _add_to_group(cognito, pool_id, username, group)
        print(f"  Done: {username} / {args.password} (group: {group})")

    cognito.admin_update_user_attributes(
        UserPoolId=pool_id,
        Username="sme@test.com",
        UserAttributes=[{"Name": "custom:company_id", "Value": "DEMO-C001"}],
    )
    print("  Set custom:company_id=DEMO-C001 on sme@test.com")

    print()
    print("=== Test users ready ===")
    print("Login at http://localhost:5173 with:")
    for username, _ in USERS:
        print(f"  {username} / {args.password}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ClientError as e:
        print(f"[error] {e.response['Error']['Code']}: {e.response['Error']['Message']}", file=sys.stderr)
        sys.exit(1)
