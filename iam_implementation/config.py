"""Resource naming and role/policy wiring for the credit-cert IAM layer
.

Mirrors network_implementation/config.py: names and structure in one
place so provision_iam.py and audit_iam.py agree. See DESIGN.md §2 and
DESIGN.md §18 for the authoritative permission boundaries.
"""

REGION = "us-east-1"

# Roles that a human/bank principal assumes (trust_human.json), vs Lambda
# execution roles the Lambda service assumes (trust_lambda.json).
HUMAN_ROLES = ("sme", "staff", "bank", "admin", "reviewer")
LAMBDA_ROLES = (
    "verify", "issue", "expiry", "authorizer", "result", "purge", "notify",
    # Workflow handler roles:
    "applications", "upload", "apply", "employee", "reviewer_handler",
)

# role key -> (role name template, policy file, trust file)
ROLE_SPECS = {
    # Human roles (assumed via Cognito groups, MFA required):
    "sme":        ("credit-cert-sme-{env}",                 "sme_policy.json",                    "trust_human.json"),
    "staff":      ("credit-cert-staff-{env}",               "staff_policy.json",                  "trust_human.json"),
    "bank":       ("credit-cert-bank-{env}",                "bank_policy.json",                   "trust_human.json"),
    "admin":      ("credit-cert-admin-{env}",               "admin_policy.json",                  "trust_human.json"),
    "reviewer":   ("credit-cert-reviewer-{env}",            "reviewer_policy.json",               "trust_human.json"),
    # Lambda execution roles (one per handler):
    "verify":            ("credit-cert-verify-role-{env}",        "verify_lambda_policy.json",            "trust_lambda.json"),
    "issue":             ("credit-cert-issue-role-{env}",         "issue_lambda_policy.json",             "trust_lambda.json"),
    "expiry":            ("credit-cert-expiry-role-{env}",        "expiry_lambda_policy.json",            "trust_lambda.json"),
    "authorizer":        ("credit-cert-authorizer-role-{env}",    "authorizer_lambda_policy.json",        "trust_lambda.json"),
    "result":            ("credit-cert-result-role-{env}",        "result_lambda_policy.json",            "trust_lambda.json"),
    "purge":             ("credit-cert-purge-role-{env}",         "purge_lambda_policy.json",             "trust_lambda.json"),
    "notify":            ("credit-cert-notify-role-{env}",        "notify_lambda_policy.json",            "trust_lambda.json"),
    "applications":      ("credit-cert-applications-role-{env}",  "applications_lambda_policy.json",      "trust_lambda.json"),
    "upload":            ("credit-cert-upload-role-{env}",        "upload_lambda_policy.json",            "trust_lambda.json"),
    "apply":             ("credit-cert-apply-role-{env}",         "apply_lambda_policy.json",             "trust_lambda.json"),
    "employee":          ("credit-cert-employee-role-{env}",      "employee_lambda_policy.json",          "trust_lambda.json"),
    "reviewer_handler":  ("credit-cert-reviewer-handler-role-{env}", "reviewer_handler_lambda_policy.json", "trust_lambda.json"),
}


def role_name(role_key: str, env: str) -> str:
    return ROLE_SPECS[role_key][0].format(env=env)


def policy_name(role_key: str, env: str) -> str:
    return f"{role_name(role_key, env)}-policy"


def substitutions(env: str, region: str, account: str, api_id: str) -> dict:
    """Placeholder -> value map applied to every policy JSON before use."""
    return {
        "__ENV__": env,
        "__REGION__": region,
        "__ACCOUNT__": account,
        "__API_ID__": api_id,
    }
