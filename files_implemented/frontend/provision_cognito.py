"""
Cognito provisioning for the credit-cert project..

Creates a Cognito User Pool with 4 groups: SME, Employee, Reviewer, Bank.
Each group maps to the corresponding IAM role (iam_implementation/).

Run once:
    python provision_cognito.py --env dev --account <account-id>
"""

import argparse
import json
import sys
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

REGION = "us-east-1"
ROOT = Path(__file__).resolve().parent.parent.parent

GROUPS = ["SME", "Employee", "Reviewer", "Bank"]

CLIENT_AUTH_FLOWS = [
    "ALLOW_USER_SRP_AUTH",
    "ALLOW_REFRESH_TOKEN_AUTH",
    "ALLOW_ADMIN_USER_PASSWORD_AUTH",  # admin auth flow for demo user setup
]


def _load_state_pool_id(env: str) -> str | None:
    state_file = ROOT / f"cognito-state-{env}.json"
    if not state_file.exists():
        return None
    state = json.loads(state_file.read_text(encoding="utf-8"))
    return state.get("pool_id")


def _list_pools_by_name(cognito, pool_name: str) -> list[dict]:
    pools: list[dict] = []
    token = None
    while True:
        kwargs = {"MaxResults": 60}
        if token:
            kwargs["NextToken"] = token
        resp = cognito.list_user_pools(**kwargs)
        pools.extend(p for p in resp.get("UserPools", []) if p.get("Name") == pool_name)
        token = resp.get("NextToken")
        if not token:
            break
    return pools


def _describe_pool(cognito, pool_id: str) -> dict:
    return cognito.describe_user_pool(UserPoolId=pool_id)["UserPool"]


def _select_existing_pool(cognito, env: str, pool_name: str, matches: list[dict]) -> str | None:
    expected_client_name = f"credit-cert-web-{env}"
    tagged_pools: list[dict] = []
    client_pools: list[dict] = []

    for pool in matches:
        pool_id = pool["Id"]
        details = _describe_pool(cognito, pool_id)
        tags = details.get("Tags") or {}
        if tags.get("project") == "credit-cert" and tags.get("env") == env:
            tagged_pools.append(details)
        if _find_app_client(cognito, pool_id, expected_client_name):
            client_pools.append(details)

    candidates = tagged_pools or client_pools
    if len(candidates) == 1:
        pool_id = candidates[0]["Id"]
        print(f"[exists]  User Pool: {pool_name} ({pool_id})")
        return pool_id

    if len(candidates) > 1:
        candidates.sort(key=lambda pool: pool.get("CreationDate"), reverse=True)
        pool_id = candidates[0]["Id"]
        print(
            f"[warn]    Multiple candidate pools matched {pool_name!r}; using newest tagged/client match {pool_id}"
        )
        return pool_id

    return None


def _resolve_pool_id(cognito, env: str, pool_name: str) -> str:
    """Reuse pool from state file or single name match; never create duplicates silently."""
    state_pool = _load_state_pool_id(env)
    if state_pool:
        try:
            cognito.describe_user_pool(UserPoolId=state_pool)
            print(f"[exists]  User Pool from state: {pool_name} ({state_pool})")
            return state_pool
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code != "ResourceNotFoundException":
                raise
            print(f"[warn]    State pool {state_pool} not found — searching by name")

    matches = _list_pools_by_name(cognito, pool_name)
    if len(matches) == 1:
        pool_id = matches[0]["Id"]
        print(f"[exists]  User Pool: {pool_name} ({pool_id})")
        return pool_id
    if len(matches) > 1:
        resolved = _select_existing_pool(cognito, env, pool_name, matches)
        if resolved:
            return resolved

        ids = ", ".join(p["Id"] for p in matches)
        raise RuntimeError(
            f"Multiple Cognito pools named {pool_name!r}: {ids}. "
            f"Delete orphans in the console or set cognito-state-{env}.json pool_id."
        )

    pool = cognito.create_user_pool(
        PoolName=pool_name,
        Policies={"PasswordPolicy": {
            "MinimumLength": 8,
            "RequireUppercase": True,
            "RequireNumbers": True,
            "RequireSymbols": True,
        }},
        AutoVerifiedAttributes=["email"],
        UsernameAttributes=["email"],
        Schema=[
            {"Name": "email", "Required": True, "Mutable": True},
            {"Name": "company_id", "Required": False, "Mutable": True,
             "AttributeDataType": "String"},
        ],
        UserPoolTags={"project": "credit-cert", "env": env},
    )
    pool_id = pool["UserPool"]["Id"]
    print(f"[created] User Pool: {pool_name} ({pool_id})")
    return pool_id


def _find_app_client(cognito, pool_id: str, client_name: str) -> dict | None:
    token = None
    while True:
        kwargs = {"UserPoolId": pool_id, "MaxResults": 60}
        if token:
            kwargs["NextToken"] = token
        resp = cognito.list_user_pool_clients(**kwargs)
        for c in resp.get("UserPoolClients", []):
            if c.get("ClientName") == client_name:
                return c
        token = resp.get("NextToken")
        if not token:
            break
    return None


def _ensure_app_client(cognito, pool_id: str, env: str) -> str:
    client_name = f"credit-cert-web-{env}"
    existing = _find_app_client(cognito, pool_id, client_name)
    update_kwargs = {
        "ClientName": client_name,
        "ExplicitAuthFlows": CLIENT_AUTH_FLOWS,
        "PreventUserExistenceErrors": "ENABLED",
        "SupportedIdentityProviders": ["COGNITO"],
    }
    if existing:
        client_id = existing["ClientId"]
        cognito.update_user_pool_client(
            UserPoolId=pool_id,
            ClientId=client_id,
            **update_kwargs,
        )
        print(f"[updated] App Client: {client_name} ({client_id})")
        return client_id

    client = cognito.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=client_name,
        GenerateSecret=False,
        ExplicitAuthFlows=CLIENT_AUTH_FLOWS,
        PreventUserExistenceErrors="ENABLED",
        SupportedIdentityProviders=["COGNITO"],
    )
    client_id = client["UserPoolClient"]["ClientId"]
    print(f"[created] App Client: {client_name} ({client_id})")
    return client_id


def provision_cognito(cognito, env: str, account: str) -> dict:
    pool_name = f"credit-cert-{env}"
    pool_id = _resolve_pool_id(cognito, env, pool_name)
    client_id = _ensure_app_client(cognito, pool_id, env)

    for group in GROUPS:
        role_key = group.lower() if group != "SME" else "sme"
        role_arn = f"arn:aws:iam::{account}:role/credit-cert-{role_key}-{env}"
        created = False
        for attempt_role in (role_arn, None):
            try:
                kwargs = {
                    "UserPoolId": pool_id,
                    "GroupName": group,
                    "Description": f"credit-cert {group} group ({env})",
                }
                if attempt_role:
                    kwargs["RoleArn"] = attempt_role
                cognito.create_group(**kwargs)
                suffix = f" -> {attempt_role}" if attempt_role else " (no IAM role — PassRole blocked)"
                print(f"[created] Group: {group}{suffix}")
                created = True
                break
            except ClientError as e:
                code = e.response["Error"]["Code"]
                if "GroupExistsException" in code or "already exists" in str(e).lower():
                    print(f"[exists]  Group: {group}")
                    created = True
                    break
                if code == "AccessDeniedException" and attempt_role is not None:
                    continue
                raise
        if not created:
            raise RuntimeError(f"Failed to create Cognito group {group}")

    return {"pool_id": pool_id, "client_id": client_id}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env", default="dev")
    parser.add_argument("--region", default=REGION)
    parser.add_argument("--account", required=True, help="AWS account ID")
    args = parser.parse_args()

    session = boto3.session.Session(region_name=args.region)
    cognito = session.client("cognito-idp")

    result = provision_cognito(cognito, args.env, args.account)

    state_file = ROOT / f"cognito-state-{args.env}.json"
    state_file.write_text(
        json.dumps({"pool_id": result["pool_id"], "client_id": result["client_id"]}, indent=2),
        encoding="utf-8",
    )
    print(f"\nDone.")
    print(f"  User Pool ID : {result['pool_id']}")
    print(f"  App Client ID: {result['client_id']}")
    print(f"  State file   : {state_file.name}")
    print(f"\nSync root .env: powershell -File scripts/fill_env_from_state.ps1")
    return 0


if __name__ == "__main__":
    sys.exit(main())
