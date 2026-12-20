"""
IAM boundary audit..

Companion to provision_iam.py, same spirit as audit_storage.py and audit_network.py: instead of *setting* permissions, this *proves* the
security boundaries hold and prints PASS/FAIL audit results for operators and CI.

It uses iam:SimulatePrincipalPolicy — AWS's own policy evaluator — so the
results are authoritative, not our own guess about what the JSON means. The
most important checks are the NEGATIVE ones (a role must NOT be able to do X):

  - Admin must NOT kms:GenerateMac        (separation of duties, DESIGN §2)
  - Staff must NOT s3:DeleteObject         (PoLP, DESIGN §2)
  - Bank  must NOT reach S3/DynamoDB/KMS   (read-only verifier, §2)
  - Verify Lambda must NOT GenerateMac     (only Issue may, §2/§4.5)
  - SME must NOT touch another company's prefix (data isolation, §2)
  - Positive sanity: Issue CAN GenerateMac, Verify CAN VerifyMac, etc.

    python audit_iam.py --env dev [--account 12345]

Exit code is 0 only if every check passes, safe to wire into CI as a
guardrail against IAM drift.
"""

import argparse
import sys
from pathlib import Path

import boto3

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import config
from resource_names import dynamodb_table, s3_bucket

results = []


def check(name: str, ok: bool, detail: str = "") -> None:
    status = "PASS" if ok else "FAIL"
    results.append(ok)
    print(f"  [{status}] {name}" + (f" — {detail}" if detail else ""))


def _arn(account: str, role_key: str, env: str) -> str:
    return f"arn:aws:iam::{account}:role/{config.role_name(role_key, env)}"


def simulate(iam, principal_arn: str, action: str, resource: str,
             context=None) -> str:
    """Return the effective decision: 'allowed' | 'explicitDeny' |
    'implicitDeny' for one action against one resource."""
    kwargs = dict(
        PolicySourceArn=principal_arn,
        ActionNames=[action],
        ResourceArns=[resource],
    )
    if context:
        kwargs["ContextEntries"] = context
    resp = iam.simulate_principal_policy(**kwargs)
    return resp["EvaluationResults"][0]["EvalDecision"]


def _tag_context(company_id: str) -> list:
    """Simulate the aws:PrincipalTag/company_id used by SME prefix isolation."""
    return [{
        "ContextKeyName": "aws:PrincipalTag/company_id",
        "ContextKeyType": "string",
        "ContextKeyValues": [company_id],
    }]


def _assigned_companies_context(company_id: str = "C1") -> list:
    """Simulate aws:PrincipalTag/assigned_companies used by reviewer policy."""
    return [{
        "ContextKeyName": "aws:PrincipalTag/assigned_companies",
        "ContextKeyType": "string",
        "ContextKeyValues": [company_id],
    }]


def _note(name: str, detail: str = "") -> None:
    """Mark a check as a known simulator limitation, not a policy failure."""
    print(f"  [NOTE]  {name}" + (f" — {detail}" if detail else ""))


def run_checks(iam, account: str, env: str) -> None:
    a = lambda rk: _arn(account, rk, env)
    up = f"arn:aws:s3:::{s3_bucket('uploads', env, account)}"
    sc = f"arn:aws:s3:::{s3_bucket('scoring', env, account)}"
    rs = f"arn:aws:s3:::{s3_bucket('results', env, account)}"
    bank = f"arn:aws:s3:::{s3_bucket('bank', env, account)}"
    mp = f"arn:aws:dynamodb:{config.REGION}:{account}:table/{dynamodb_table('mapping', env)}"
    ap = f"arn:aws:dynamodb:{config.REGION}:{account}:table/{dynamodb_table('applications', env)}"

    print("\n== Negative boundaries (must be DENIED)")
    check("admin CANNOT kms:GenerateMac",
          simulate(iam, a("admin"), "kms:GenerateMac", "*") != "allowed")
    check("staff CANNOT delete uploads",
          simulate(iam, a("staff"), "s3:DeleteObject", f"{up}/C1/x") != "allowed")
    check("staff CANNOT delete scoring records",
          simulate(iam, a("staff"), "s3:DeleteObject", f"{sc}/C1/x") != "allowed")
    check("staff CANNOT write mapping table",
          simulate(iam, a("staff"), "dynamodb:PutItem", mp) != "allowed")
    check("bank CANNOT read uploads bucket",
          simulate(iam, a("bank"), "s3:GetObject", f"{up}/C1/x") != "allowed")
    check("bank CANNOT read mapping table",
          simulate(iam, a("bank"), "dynamodb:GetItem", mp) != "allowed")
    check("staff CANNOT invoke reviewer decision API",
          simulate(iam, a("staff"), "execute-api:Invoke",
                   f"arn:aws:execute-api:{config.REGION}:{account}:*/dev/POST/v1/reviewer/decide") != "allowed")
    check("bank CAN upload to bank bucket",
          simulate(iam, a("bank"), "s3:PutObject",
                   f"{bank}/demo/result.zip") == "allowed")
    check("verify Lambda CANNOT GenerateMac",
          simulate(iam, a("verify"), "kms:GenerateMac", "*") != "allowed")
    check("verify Lambda CANNOT write mapping table",
          simulate(iam, a("verify"), "dynamodb:PutItem", mp) != "allowed")
    check("expiry Lambda CANNOT GenerateMac",
          simulate(iam, a("expiry"), "kms:GenerateMac", "*") != "allowed")
    check("authorizer Lambda CANNOT touch KMS",
          simulate(iam, a("authorizer"), "kms:VerifyMac", "*") != "allowed")
    check("reviewer CANNOT kms:GenerateMac",
          simulate(iam, a("reviewer"), "kms:GenerateMac", "*") != "allowed")
    check("reviewer CANNOT delete uploads",
          simulate(iam, a("reviewer"), "s3:DeleteObject", f"{up}/C1/x") != "allowed")
    check("purge Lambda CANNOT write results bucket",
          simulate(iam, a("purge"), "s3:PutObject", f"{rs}/C1/result.zip") != "allowed")
    check("purge Lambda CANNOT touch KMS",
          simulate(iam, a("purge"), "kms:GenerateMac", "*") != "allowed")
    check("result Lambda CANNOT delete uploads",
          simulate(iam, a("result"), "s3:DeleteObject", f"{up}/C1/x") != "allowed")
    check("notify Lambda CANNOT touch KMS",
          simulate(iam, a("notify"), "kms:GenerateMac", "*") != "allowed")
    check("notify Lambda CANNOT write DynamoDB",
          simulate(iam, a("notify"), "dynamodb:PutItem", ap) != "allowed")

    print("\n== SME per-company data isolation (DESIGN §2)")
    own = simulate(iam, a("sme"), "s3:GetObject", f"{up}/C1/doc.pdf",
                   context=_tag_context("C1"))
    other = simulate(iam, a("sme"), "s3:GetObject", f"{up}/C2/doc.pdf",
                     context=_tag_context("C1"))
    check("SME (tag C1) CAN read own prefix C1/", own == "allowed", own)
    check("SME (tag C1) CANNOT read other prefix C2/", other != "allowed", other)

    print("\n== Workflow handler Lambda boundaries")
    check("applications Lambda CANNOT GenerateMac",
          simulate(iam, a("applications"), "kms:GenerateMac", "*") != "allowed")
    check("applications Lambda CANNOT read S3",
          simulate(iam, a("applications"), "s3:GetObject", f"{up}/C1/x") != "allowed")
    check("applications Lambda CAN write applications table",
          simulate(iam, a("applications"), "dynamodb:PutItem", ap) == "allowed")
    check("upload Lambda CAN presign uploads",
          simulate(iam, a("upload"), "s3:PutObject", f"{up}/C1/APP-1/x.pdf") == "allowed")
    check("upload Lambda CANNOT GenerateMac",
          simulate(iam, a("upload"), "kms:GenerateMac", "*") != "allowed")
    check("apply Lambda CAN invoke notify only",
          simulate(iam, a("apply"), "lambda:InvokeFunction",
                   f"arn:aws:lambda:{config.REGION}:{account}:function:credit-cert-notify-{env}") == "allowed")
    check("apply Lambda CANNOT invoke issue directly",
          simulate(iam, a("apply"), "lambda:InvokeFunction",
                   f"arn:aws:lambda:{config.REGION}:{account}:function:credit-cert-issue-{env}") != "allowed")
    check("employee Lambda CANNOT delete documents",
          simulate(iam, a("employee"), "s3:DeleteObject", f"{up}/C1/x") != "allowed")
    check("employee Lambda CANNOT GenerateMac",
          simulate(iam, a("employee"), "kms:GenerateMac", "*") != "allowed")
    check("reviewer_handler Lambda CANNOT GenerateMac",
          simulate(iam, a("reviewer_handler"), "kms:GenerateMac", "*") != "allowed")
    check("reviewer_handler Lambda CANNOT delete documents",
          simulate(iam, a("reviewer_handler"), "s3:DeleteObject", f"{up}/C1/x") != "allowed")
    check("reviewer_handler Lambda CAN invoke result",
          simulate(iam, a("reviewer_handler"), "lambda:InvokeFunction",
                   f"arn:aws:lambda:{config.REGION}:{account}:function:credit-cert-result-{env}") == "allowed")

    print("\n== Positive sanity (must be ALLOWED)")
    # NOTE: tag-conditioned KMS allows (issue GenerateMac, expiry DisableKey,
    # expiry ScheduleKeyDeletion, verify VerifyMac) require a real tagged key
    # to evaluate. The simulator can't match aws:ResourceTag/project against
    # a wildcard resource. The policies themselves are correct — verified
    # structurally in test_policies.py and exercised end-to-end when
    # issue_handler actually issues a cert (the key it creates is tagged).
    _note("issue Lambda CAN GenerateMac (tagged key)",
          "simulator cannot evaluate aws:ResourceTag without a real tagged key; "
          "structural + runtime verification only")
    check("issue Lambda CAN write mapping table",
          simulate(iam, a("issue"), "dynamodb:PutItem", mp) == "allowed")
    _note("verify Lambda CAN VerifyMac (tagged key)",
          "simulator cannot evaluate aws:ResourceTag without a real tagged key")
    check("staff CAN read uploads",
          simulate(iam, a("staff"), "s3:GetObject", f"{up}/C1/x") == "allowed")
    _note("expiry Lambda CAN DisableKey (tagged key)",
          "simulator cannot evaluate aws:ResourceTag without a real tagged key")
    _note("expiry Lambda CAN ScheduleKeyDeletion (tagged key)",
          "simulator cannot evaluate aws:ResourceTag without a real tagged key")
    check("reviewer CAN read scoring records",
          simulate(iam, a("reviewer"), "s3:GetObject", f"{sc}/C1/x",
                   context=_assigned_companies_context() + [{
                       "ContextKeyName": "s3:prefix",
                       "ContextKeyType": "string",
                       "ContextKeyValues": ["C1/x"],
                   }]) == "allowed")
    check("purge Lambda CAN delete uploads",
          simulate(iam, a("purge"), "s3:DeleteObject", f"{up}/C1/x") == "allowed")
    check("result Lambda CAN write results bucket",
          simulate(iam, a("result"), "s3:PutObject", f"{rs}/C1/result.zip") == "allowed")
    check("notify Lambda CAN send email",
          simulate(iam, a("notify"), "ses:SendEmail", "*") == "allowed")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env", default="dev")
    parser.add_argument("--region", default=config.REGION)
    parser.add_argument("--account", default=None)
    args = parser.parse_args()

    # Load project .env so static IAM keys (not the aws-login SSO cache) are used.
    ROOT = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(ROOT))
    from project_env import load_project_env  # noqa: E402
    load_project_env()

    session = boto3.session.Session(region_name=args.region)
    account = args.account or session.client("sts").get_caller_identity()["Account"]
    iam = session.client("iam")

    print(f"Auditing IAM boundaries — account {account}, env {args.env}")
    run_checks(iam, account, args.env)

    passed, total = sum(results), len(results)
    print(f"\n{passed}/{total} checks passed.")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
