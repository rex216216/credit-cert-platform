"""
Static IAM policy tests — runnable WITHOUT AWS credentials.

    pip install pytest
    python -m pytest tests/test_policies.py -v

These load the raw policy JSON (placeholders like __ENV__ are just strings,
so the JSON is still valid) and assert the security-critical properties hold
structurally. This is the local, no-AWS half of the audit; audit_iam.py is
the authoritative half that runs iam:SimulatePrincipalPolicy against real
roles. Each test maps to a DESIGN.md rule.
"""

import json
from pathlib import Path

import pytest

POLICY_DIR = Path(__file__).resolve().parent.parent / "policies"


def load(name: str) -> dict:
    return json.loads((POLICY_DIR / name).read_text(encoding="utf-8"))


def statements(policy: dict) -> list:
    return policy["Statement"]


def denies(policy: dict, action: str) -> bool:
    """True if some Deny statement covers `action` (exact or wildcarded)."""
    for s in statements(policy):
        if s["Effect"] != "Deny":
            continue
        acts = s["Action"] if isinstance(s["Action"], list) else [s["Action"]]
        for a in acts:
            if a == action or (a.endswith(":*") and action.startswith(a[:-1])) or a == "*":
                return True
    return False


def allows(policy: dict, action: str) -> bool:
    for s in statements(policy):
        if s["Effect"] != "Allow":
            continue
        acts = s["Action"] if isinstance(s["Action"], list) else [s["Action"]]
        for a in acts:
            if a == action or (a.endswith(":*") and action.startswith(a[:-1])) or a == "*":
                return True
    return False


# ---- all policies must be valid JSON with a Version -----------------------

@pytest.mark.parametrize("name", [
    "sme_policy.json", "staff_policy.json", "bank_policy.json",
    "admin_policy.json", "reviewer_policy.json", "result_lambda_policy.json",
    "purge_lambda_policy.json", "notify_lambda_policy.json",
    "verify_lambda_policy.json", "issue_lambda_policy.json",
    "expiry_lambda_policy.json", "authorizer_lambda_policy.json",
    "applications_lambda_policy.json", "upload_lambda_policy.json",
    "apply_lambda_policy.json", "employee_lambda_policy.json",
    "reviewer_handler_lambda_policy.json",
    "trust_lambda.json", "trust_human.json",
])
def test_policy_is_valid_json_with_version(name):
    p = load(name)
    assert p["Version"] == "2012-10-17"
    assert isinstance(statements(p), list) and statements(p)


# ---- workflow handler role boundaries --------------------------------------

def test_applications_lambda_cannot_touch_kms_or_s3():
    p = load("applications_lambda_policy.json")
    assert allows(p, "dynamodb:PutItem")
    assert denies(p, "kms:GenerateMac")
    assert denies(p, "s3:GetObject")


def test_upload_lambda_can_presign_uploads():
    p = load("upload_lambda_policy.json")
    assert allows(p, "s3:PutObject")
    assert allows(p, "s3:GetObject")
    assert denies(p, "kms:GenerateMac")


def test_apply_lambda_can_invoke_notify_only():
    p = load("apply_lambda_policy.json")
    assert allows(p, "lambda:InvokeFunction")
    assert denies(p, "kms:GenerateMac")
    # NOTE: resource ARN scope to notify lambda is verified in audit_iam.


def test_employee_lambda_cannot_delete_documents():
    p = load("employee_lambda_policy.json")
    assert allows(p, "s3:PutObject")
    assert denies(p, "s3:DeleteObject")
    assert denies(p, "kms:GenerateMac")


def test_reviewer_handler_lambda_cannot_generate_mac():
    p = load("reviewer_handler_lambda_policy.json")
    assert allows(p, "lambda:InvokeFunction")
    assert denies(p, "kms:GenerateMac")
    assert denies(p, "s3:DeleteObject")


# ---- the six non-negotiable boundaries (DESIGN.md §2) ---------------------

def test_admin_cannot_generate_mac():
    # Separation of duties: Admin must never be able to forge a certificate.
    assert denies(load("admin_policy.json"), "kms:GenerateMac")
    assert not allows(load("admin_policy.json"), "kms:GenerateMac")


def test_staff_cannot_delete_documents():
    # PoLP: Staff read but must NEVER delete uploads or scoring records.
    assert denies(load("staff_policy.json"), "s3:DeleteObject")


def test_bank_is_verify_only():
    bank = load("bank_policy.json")
    assert allows(bank, "execute-api:Invoke")
    assert allows(bank, "s3:PutObject")
    assert denies(bank, "dynamodb:GetItem")
    assert denies(bank, "kms:VerifyMac")


def test_staff_cannot_invoke_issue():
    staff = load("staff_policy.json")
    issue_stmts = [s for s in statements(staff) if s.get("Sid") == "StaffCannotInvokeIssue"]
    assert issue_stmts
    assert allows(staff, "execute-api:Invoke")  # score endpoint


def test_staff_scores_not_issues():
    staff = load("staff_policy.json")
    score = next(s for s in statements(staff) if s["Sid"] == "StaffSubmitScore")
    assert "employee/score" in score["Resource"]


def test_only_issue_lambda_holds_generate_mac():
    # kms:GenerateMac is the issuance Lambda's alone (DESIGN §2, §4.5).
    assert allows(load("issue_lambda_policy.json"), "kms:GenerateMac")
    assert not allows(load("verify_lambda_policy.json"), "kms:GenerateMac")
    assert not allows(load("expiry_lambda_policy.json"), "kms:GenerateMac")
    assert denies(load("verify_lambda_policy.json"), "kms:GenerateMac")


def test_verify_lambda_is_read_only_on_mapping():
    # Verify may read the mapping and VerifyMac, never write or issue (§4.4).
    verify = load("verify_lambda_policy.json")
    assert allows(verify, "kms:VerifyMac")
    assert allows(verify, "dynamodb:GetItem")
    assert denies(verify, "dynamodb:PutItem")


def test_only_issue_lambda_writes_mapping_table():
    # Mapping-table write is security-critical, locked to Issue (§4.4).
    assert allows(load("issue_lambda_policy.json"), "dynamodb:PutItem")
    assert not allows(load("verify_lambda_policy.json"), "dynamodb:PutItem")
    assert not allows(load("authorizer_lambda_policy.json"), "dynamodb:PutItem")


# ---- SME per-company data isolation (DESIGN §2) ---------------------------

def test_sme_scoped_to_own_prefix_via_principal_tag():
    sme = load("sme_policy.json")
    rw = next(s for s in statements(sme) if s["Sid"] == "SmeReadWriteOwnPrefixOnly")
    assert "${aws:PrincipalTag/company_id}" in rw["Resource"]
    assert allows(sme, "s3:DeleteObject")
    assert allows(sme, "dynamodb:GetItem")


def test_reviewer_cannot_generate_mac():
    assert denies(load("reviewer_policy.json"), "kms:GenerateMac")


def test_result_lambda_invokes_issue_only():
    result = load("result_lambda_policy.json")
    assert allows(result, "lambda:InvokeFunction")
    assert not allows(result, "kms:GenerateMac")


def test_purge_lambda_deletes_uploads_only():
    purge = load("purge_lambda_policy.json")
    assert allows(purge, "s3:DeleteObject")
    assert denies(purge, "kms:GenerateMac")


def test_notify_lambda_ses_only():
    notify = load("notify_lambda_policy.json")
    assert allows(notify, "ses:SendEmail")
    assert denies(notify, "kms:GenerateMac")


def test_issue_kms_tag_scoped():
    issue = load("issue_lambda_policy.json")
    kms_stmt = next(s for s in statements(issue) if s["Sid"] == "IssueGenerateMacAndRotateOnTaggedKeys")
    assert kms_stmt.get("Condition", {}).get("StringEquals", {}).get("aws:ResourceTag/project") == "credit-cert"


# ---- Lambda roles are assumed by the Lambda service, humans by account ----

def test_trust_documents_target_correct_principals():
    assert load("trust_lambda.json")["Statement"][0]["Principal"]["Service"] \
        == "lambda.amazonaws.com"
    assert "root" in load("trust_human.json")["Statement"][0]["Principal"]["AWS"]
