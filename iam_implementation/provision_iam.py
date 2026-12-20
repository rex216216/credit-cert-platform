"""
IAM provisioning script..

Creates the four principal roles (SME, Staff, Bank, Admin) and the four
Lambda execution roles (verify, issue, expiry, authorizer), each with a
least-privilege policy that ENFORCES the boundaries the rest of the team
only assumes (DESIGN.md §2, DESIGN.md §18):

  - SME  : read/write ONLY its own {company_id}/ prefix, never delete
  - Staff: read uploads + write scoring, NEVER delete documents (PoLP)
  - Bank : execute-api:Invoke on POST /v1/verify ONLY, no backend access
  - Admin: manage resources but explicitly DENIED kms:GenerateMac
  - Lambda roles: one narrow policy each; only Issue holds GenerateMac and
    mapping-table write; only Verify holds VerifyMac; only Expiry disables.

    python provision_iam.py --env dev --api-id abc123 [--account 12345]

Some AWS accounts restrict `iam:CreateRole`. Use --dry-run to render every
policy to ./rendered/ without calling AWS — paste that JSON into the Console
if role creation is blocked.
mTLS is scaffolded separately as "designed, partially demo'd".
"""

import argparse
import json
import sys
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

import config

POLICY_DIR = Path(__file__).resolve().parent / "policies"
RENDER_DIR = Path(__file__).resolve().parent / "rendered"


def render_policy(filename: str, subs: dict) -> dict:
    """Load a policy JSON and apply the placeholder substitutions."""
    text = (POLICY_DIR / filename).read_text(encoding="utf-8")
    for placeholder, value in subs.items():
        text = text.replace(placeholder, value)
    return json.loads(text)


def _account_id(session, override: str | None) -> str:
    if override:
        return override
    return session.client("sts").get_caller_identity()["Account"]


def create_role(iam, role_key: str, env: str, subs: dict) -> None:
    name = config.role_name(role_key, env)
    _, policy_file, trust_file = config.ROLE_SPECS[role_key]

    trust = render_policy(trust_file, subs)
    policy = render_policy(policy_file, subs)

    try:
        iam.create_role(
            RoleName=name,
            AssumeRolePolicyDocument=json.dumps(trust),
            Description=f"credit-cert {role_key} role ({env}) - credit-cert",
            Tags=[{"Key": "project", "Value": "credit-cert"},
                  {"Key": "env", "Value": env}],
        )
        print(f"[created] role {name}")
    except ClientError as e:
        if e.response["Error"]["Code"] == "EntityAlreadyExists":
            print(f"[exists]  role {name}")
        else:
            raise

    iam.put_role_policy(
        RoleName=name,
        PolicyName=config.policy_name(role_key, env),
        PolicyDocument=json.dumps(policy),
    )
    print(f"          -> inline policy attached ({policy_file})")


def do_render(env: str, subs: dict) -> None:
    """Write every rendered policy + trust doc to ./rendered/ (no AWS)."""
    RENDER_DIR.mkdir(parents=True, exist_ok=True)
    for role_key, (_, policy_file, trust_file) in config.ROLE_SPECS.items():
        for src in (policy_file, trust_file):
            # Short prefix avoids Windows MAX_PATH failures in deep OneDrive trees
            out = RENDER_DIR / f"{role_key}__{src}"
            out.write_text(
                json.dumps(render_policy(src, subs), indent=2), encoding="utf-8"
            )
            print(f"[rendered] {out.name}")
    print(f"\nRendered to {RENDER_DIR}. Paste these into the IAM Console if "
          f"role creation is restricted in your AWS account.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env", default="dev")
    parser.add_argument("--region", default=config.REGION)
    parser.add_argument("--account", default=None,
                        help="AWS account id (auto-detected via STS if omitted)")
    parser.add_argument("--api-id", default="__API_ID__",
                        help="API Gateway id from provision_network.py")
    parser.add_argument("--dry-run", action="store_true",
                        help="render policies to ./rendered/ without calling AWS")
    args = parser.parse_args()

    # Load project .env so static IAM keys (not aws-login SSO cache) are used.
    ROOT = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(ROOT))
    from project_env import load_project_env  # noqa: E402
    load_project_env()

    if args.dry_run:
        subs = config.substitutions(args.env, args.region,
                                    args.account or "__ACCOUNT__", args.api_id)
        do_render(args.env, subs)
        return 0

    session = boto3.session.Session(region_name=args.region)
    account = _account_id(session, args.account)
    subs = config.substitutions(args.env, args.region, account, args.api_id)
    iam = session.client("iam")

    print(f"Account: {account}  Region: {args.region}  Env: {args.env}\n")
    for role_key in config.ROLE_SPECS:
        create_role(iam, role_key, args.env, subs)
        print()

    print("Done. Next: python audit_iam.py --env", args.env,
          "  (proves the boundaries hold)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
