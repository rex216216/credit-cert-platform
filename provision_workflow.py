"""
Workflow Lambda provisioning script — deploys 9 workflow Lambdas + issue Lambda,
expiry Lambda, and adds their API Gateway routes with a Cognito authorizer.

Run after provision_network.py:

    python provision_workflow.py --env dev --account <ACCOUNT> \
        --api-id <API_ID> --cognito-pool-id <POOL_ID>

By default each Lambda gets its OWN dedicated IAM role with a least-privilege
policy loaded from iam_implementation/policies/<handler>_lambda_policy.json
(or the existing issue/expiry/purge/notify/result policies for those handlers).

To fall back to a single shared role, pass --role-arn.
"""

import argparse
import io
import json
import os
import sys
import time
import zipfile
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

from resource_names import dynamodb_table, s3_buckets

REGION       = "us-east-1"
ROOT         = Path(__file__).resolve().parent
LAMBDAS_DIR  = ROOT / "files_implemented" / "lambdas"
CRYPTO_CORE  = ROOT / "files_implemented" / "crypto_core"
IAM_POLICIES = ROOT / "iam_implementation" / "policies"

# handler file -> (function name suffix, handler string, needs_crypto_core, role_key)
HANDLERS = {
    "applications_handler.py": ("applications", "applications_handler.handler", False, "applications"),
    "upload_handler.py":       ("upload",       "upload_handler.handler",       False, "upload"),
    "apply_handler.py":        ("apply",        "apply_handler.handler",        False, "apply"),
    "employee_handler.py":     ("employee",     "employee_handler.handler",     False, "employee"),
    "reviewer_handler.py":     ("reviewer",     "reviewer_handler.handler",     False, "reviewer_handler"),
    "result_handler.py":       ("result",       "result_handler.handler",       False, "result"),
    "purge_handler.py":        ("purge",        "purge_handler.handler",        False, "purge"),
    "notify_handler.py":       ("notify",       "notify_handler.handler",       False, "notify"),
    "issue_handler.py":        ("issue",        "issue_handler.handler",        True,  "issue"),
}

# expiry_lambda lives in crypto_core, deployed separately. Maps to expiry role.
EXPIRY_HANDLER = ("expiry", "expiry_lambda.lambda_handler", True, "expiry")

# Policy files in iam_implementation/policies/ for each role_key
ROLE_POLICY_FILE = {
    "applications":      "applications_lambda_policy.json",
    "upload":            "upload_lambda_policy.json",
    "apply":             "apply_lambda_policy.json",
    "employee":          "employee_lambda_policy.json",
    "reviewer_handler":  "reviewer_handler_lambda_policy.json",
    "result":            "result_lambda_policy.json",
    "purge":             "purge_lambda_policy.json",
    "notify":            "notify_lambda_policy.json",
    "issue":             "issue_lambda_policy.json",
    "expiry":            "expiry_lambda_policy.json",
}

# API routes: (http_method, path_parts)
ROUTES = [
    ("POST",   ["v1", "applications"]),
    ("PUT",    ["v1", "upload"]),
    ("DELETE", ["v1", "upload"]),
    ("GET",    ["v1", "documents"]),
    ("GET",    ["v1", "scoring"]),
    ("POST",   ["v1", "apply"]),
    ("POST",   ["v1", "employee", "score"]),
    ("POST",   ["v1", "reviewer", "decide"]),
    ("GET",    ["v1", "applications", "status"]),
]

# Lambda invoked by each route
ROUTE_LAMBDA = {
    ("POST",   "v1/applications"):        "applications",
    ("GET",    "v1/applications/status"): "applications",
    ("PUT",    "v1/upload"):              "upload",
    ("DELETE", "v1/upload"):              "upload",
    ("GET",    "v1/documents"):           "upload",
    ("GET",    "v1/scoring"):             "upload",
    ("POST",   "v1/apply"):               "apply",
    ("POST",   "v1/employee/score"):      "employee",
    ("POST",   "v1/reviewer/decide"):     "reviewer",
}


def _zip_handler(py_file: Path, with_crypto: bool) -> bytes:
    buf = io.BytesIO()
    auth_utils = LAMBDAS_DIR / "auth_utils.py"
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.write(py_file, py_file.name)
        if auth_utils.exists() and py_file.name != "auth_utils.py":
            zf.write(auth_utils, auth_utils.name)
        if with_crypto:
            for src in CRYPTO_CORE.glob("*.py"):
                if src.name not in ("test_service.py", "test_kms_client.py"):
                    zf.write(src, src.name)
    return buf.getvalue()


def _zip_crypto_handler(py_file: Path) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.write(py_file, py_file.name)
        for src in CRYPTO_CORE.glob("*.py"):
            if src.name not in ("test_service.py", "test_kms_client.py", py_file.name):
                zf.write(src, src.name)
    return buf.getvalue()


def _ensure_expiry_schedule(events, lam, fn_name: str, role_arn: str, env: str, account: str):
    """Create daily EventBridge rule to invoke expiry Lambda."""
    rule_name = f"credit-cert-expiry-{env}"
    try:
        events.put_rule(
            Name=rule_name,
            ScheduleExpression="rate(1 day)",
            State="ENABLED",
            Description="Disable KMS keys past expiry_date",
        )
    except ClientError:
        pass
    fn_arn = lam.get_function(FunctionName=fn_name)["Configuration"]["FunctionArn"]
    events.put_targets(
        Rule=rule_name,
        Targets=[{"Id": "expiry-lambda", "Arn": fn_arn}],
    )
    try:
        lam.add_permission(
            FunctionName=fn_name,
            StatementId=f"eventbridge-{env}",
            Action="lambda:InvokeFunction",
            Principal="events.amazonaws.com",
            SourceArn=f"arn:aws:events:{REGION}:{account}:rule/{rule_name}",
        )
    except ClientError as e:
        if "ResourceConflictException" not in str(e):
            raise
    print(f"[scheduled] EventBridge rule {rule_name} -> {fn_name}")


def _fn_name(suffix: str, env: str) -> str:
    return f"credit-cert-{suffix}-{env}"


def _deploy_lambda(lam, name: str, role_arn: str, handler: str,
                   zip_bytes: bytes, env_vars: dict, timeout: int = 30):
    kwargs = dict(
        FunctionName=name, Runtime="python3.12", Role=role_arn,
        Handler=handler, Timeout=timeout, MemorySize=256,
        Environment={"Variables": env_vars},
    )
    try:
        lam.get_function(FunctionName=name)
        lam.update_function_code(FunctionName=name, ZipFile=zip_bytes)
        # Wait for the code update to finish before touching config —
        # otherwise UpdateFunctionConfiguration fails with "update in progress".
        lam.get_waiter("function_updated").wait(FunctionName=name)
        lam.update_function_configuration(**{k: v for k, v in kwargs.items()
                                             if k != "Code"})
        lam.get_waiter("function_updated").wait(FunctionName=name)
        print(f"[updated] Lambda {name}")
    except ClientError as e:
        if e.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        kwargs["Code"] = {"ZipFile": zip_bytes}
        # IAM eventual consistency: a freshly created role may not be assumable
        # by Lambda for several seconds. Retry on that specific error.
        for attempt in range(6):
            try:
                lam.create_function(**kwargs)
                break
            except ClientError as ce:
                code = ce.response["Error"]["Code"]
                msg = ce.response["Error"].get("Message", "")
                if (code == "InvalidParameterValueException"
                        and "cannot be assumed" in msg
                        and attempt < 5):
                    time.sleep(5 * (attempt + 1))
                    continue
                raise
        lam.get_waiter("function_active").wait(FunctionName=name)
        print(f"[created] Lambda {name}")


def _allow_apigw(lam, fn_name: str, account: str, api_id: str):
    sid = f"apigw-invoke-{fn_name}"
    try:
        lam.add_permission(
            FunctionName=fn_name, StatementId=sid,
            Action="lambda:InvokeFunction",
            Principal="apigateway.amazonaws.com",
            SourceArn=f"arn:aws:execute-api:{REGION}:{account}:{api_id}/*",
        )
    except ClientError as e:
        if "ResourceConflictException" not in str(e):
            raise


def _allow_lambda_invoke(lam, target_fn: str, source_arn: str, statement_id: str):
    """Allow another Lambda (source_arn) to invoke target_fn."""
    try:
        lam.add_permission(
            FunctionName=target_fn,
            StatementId=statement_id,
            Action="lambda:InvokeFunction",
            Principal="lambda.amazonaws.com",
            SourceArn=source_arn,
        )
    except ClientError as e:
        if "ResourceConflictException" not in str(e):
            raise


def _clear_authorizer_from_methods(apigw, api_id: str, authorizer_id: str) -> None:
    """Detach authorizer from all methods so it can be deleted."""
    for resource in apigw.get_resources(restApiId=api_id)["items"]:
        rid = resource["id"]
        for method in resource.get("resourceMethods") or {}:
            if method == "OPTIONS":
                continue
            try:
                m = apigw.get_method(
                    restApiId=api_id, resourceId=rid, httpMethod=method)
            except ClientError:
                continue
            if m.get("authorizerId") != authorizer_id:
                continue
            apigw.update_method(
                restApiId=api_id, resourceId=rid, httpMethod=method,
                patchOperations=[
                    {"op": "replace", "path": "/authorizationType", "value": "NONE"},
                ],
            )


def _get_or_create_cognito_authorizer(apigw, api_id: str, pool_id: str,
                                       account: str, region: str) -> str:
    name = "cognito-user-authorizer"
    pool_arn = f"arn:aws:cognito-idp:{region}:{account}:userpool/{pool_id}"
    auths = apigw.get_authorizers(restApiId=api_id).get("items", [])
    for a in auths:
        if a.get("name") == name:
            auth_id = a["id"]
            current = (a.get("providerARNs") or [None])[0]
            if current == pool_arn:
                print(f"[exists]  Cognito authorizer {auth_id} (pool {pool_id})")
                return auth_id
            # providerARNs cannot be patched — recreate authorizer
            print(f"[stale]   authorizer {auth_id} pool mismatch; recreating for {pool_id}")
            _clear_authorizer_from_methods(apigw, api_id, auth_id)
            apigw.delete_authorizer(restApiId=api_id, authorizerId=auth_id)
            print(f"[deleted] Cognito authorizer {auth_id}")
            break
    resp = apigw.create_authorizer(
        restApiId=api_id,
        name=name,
        type="COGNITO_USER_POOLS",
        providerARNs=[pool_arn],
        identitySource="method.request.header.Authorization",
        authorizerResultTtlInSeconds=300,
    )
    print(f"[created] Cognito authorizer {resp['id']} -> {pool_id}")
    return resp["id"]


def _ensure_resource(apigw, api_id: str, parent_id: str,
                     path_part: str) -> str:
    resources = apigw.get_resources(restApiId=api_id)["items"]
    for r in resources:
        if r.get("pathPart") == path_part and r.get("parentId") == parent_id:
            return r["id"]
    resp = apigw.create_resource(
        restApiId=api_id, parentId=parent_id, pathPart=path_part)
    return resp["id"]


def _get_resource_map(apigw, api_id: str) -> dict:
    """Returns {path: resource_id} for all existing resources."""
    return {r["path"]: r["id"]
            for r in apigw.get_resources(restApiId=api_id)["items"]}


def _ensure_method(apigw, api_id: str, resource_id: str,
                   method: str, authorizer_id: str):
    try:
        existing = apigw.get_method(restApiId=api_id, resourceId=resource_id,
                                      httpMethod=method)
        if (existing.get("authorizerId") != authorizer_id
                or existing.get("authorizationType") != "COGNITO_USER_POOLS"):
            apigw.update_method(
                restApiId=api_id, resourceId=resource_id, httpMethod=method,
                patchOperations=[
                    {"op": "replace", "path": "/authorizationType",
                     "value": "COGNITO_USER_POOLS"},
                    {"op": "replace", "path": "/authorizerId",
                     "value": authorizer_id},
                ],
            )
    except ClientError:
        apigw.put_method(
            restApiId=api_id, resourceId=resource_id,
            httpMethod=method,
            authorizationType="COGNITO_USER_POOLS",
            authorizerId=authorizer_id,
            apiKeyRequired=False,
        )


def _ensure_integration(apigw, api_id: str, resource_id: str,
                         method: str, lambda_arn: str):
    uri = (f"arn:aws:apigateway:{REGION}:lambda:path/2015-03-31/functions/"
           f"{lambda_arn}/invocations")
    apigw.put_integration(
        restApiId=api_id, resourceId=resource_id, httpMethod=method,
        type="AWS_PROXY", integrationHttpMethod="POST", uri=uri,
    )


def _render_policy(filename: str, account: str, env: str, region: str) -> dict:
    """Load a policy JSON from iam_implementation/policies/ with placeholders substituted."""
    text = (IAM_POLICIES / filename).read_text(encoding="utf-8")
    for placeholder, value in {
        "__ENV__": env,
        "__REGION__": region,
        "__ACCOUNT__": account,
        "__API_ID__": "_",  # workflow Lambda policies don't reference the API id
    }.items():
        text = text.replace(placeholder, value)
    return json.loads(text)


def _ensure_lambda_role(iam, role_key: str, account: str, env: str, region: str) -> str:
    """Get or create a Lambda execution role with its designed least-privilege policy.

    Each Lambda gets its OWN role per iam_implementation/config.py ROLE_SPECS.
    Trusts lambda.amazonaws.com (+ events.amazonaws.com for expiry).
    Policy loaded from iam_implementation/policies/<file>.json and attached
    under the SAME policy name as provision_iam.py (`{role}-policy`) so both
    scripts converge on a single inline policy per role.
    """
    if role_key == "reviewer_handler":
        role_name = "credit-cert-reviewer-handler-role-dev".replace("-dev", f"-{env}")
    else:
        role_name = f"credit-cert-{role_key.replace('_', '-')}-role-{env}"
    policy_name = f"{role_name}-policy"

    try:
        existing = iam.get_role(RoleName=role_name)["Role"]
        # Update the inline policy so re-runs pick up JSON edits
        policy_doc = _render_policy(ROLE_POLICY_FILE[role_key], account, env, region)
        iam.put_role_policy(
            RoleName=role_name,
            PolicyName=policy_name,
            PolicyDocument=json.dumps(policy_doc),
        )
        return existing["Arn"]
    except ClientError as e:
        if e.response["Error"]["Code"] != "NoSuchEntity":
            raise

    # Trust lambda.amazonaws.com (+ events.amazonaws.com for the expiry Lambda,
    # which EventBridge invokes on a daily schedule).
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            },
            *(
                [{
                    "Effect": "Allow",
                    "Principal": {"Service": "events.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                }]
                if role_key == "expiry"
                else []
            ),
        ],
    }

    iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Description=f"credit-cert {role_key} Lambda execution role ({env})",
        Tags=[{"Key": "project", "Value": "credit-cert"},
              {"Key": "env", "Value": env}],
    )

    policy_doc = _render_policy(ROLE_POLICY_FILE[role_key], account, env, region)
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName=policy_name,
        PolicyDocument=json.dumps(policy_doc),
    )
    print(f"[created] IAM role {role_name}")
    time.sleep(10)  # IAM eventual consistency before Lambdas can assume it
    return f"arn:aws:iam::{account}:role/{role_name}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env",            default="dev")
    parser.add_argument("--account",        required=True)
    parser.add_argument("--api-id",         required=True)
    parser.add_argument("--role-arn",       default=None,
                        help="Fallback single role ARN for ALL Lambdas. "
                             "If omitted, each Lambda gets "
                             "its own dedicated least-privilege role.")
    parser.add_argument("--cognito-pool-id", required=True,
                        help="Cognito User Pool ID (us-east-1_xxxxxxxx)")
    parser.add_argument("--region",         default=REGION)
    args = parser.parse_args()

    # Load project .env so static IAM keys are used (not aws-login SSO cache).
    sys.path.insert(0, str(ROOT))
    from project_env import load_project_env  # noqa: E402
    load_project_env()

    session = boto3.session.Session(region_name=args.region)
    lam     = session.client("lambda")
    apigw   = session.client("apigateway")
    events  = session.client("events")
    iam     = session.client("iam")

    if args.role_arn:
        print(f"[using]  shared role {args.role_arn} for all Lambdas")

    env_base = {
        "APPLICATIONS_TABLE": dynamodb_table("applications", args.env),
        "MAPPING_TABLE":      dynamodb_table("mapping", args.env),
        "UPLOADS_BUCKET":     s3_buckets(args.env, args.account)["uploads"],
        "SCORING_BUCKET":     s3_buckets(args.env, args.account)["scoring"],
        "RESULTS_BUCKET":     s3_buckets(args.env, args.account)["results"],
        # SES_SENDER must be a SES-verified address (SES starts in sandbox
        # mode). No silent default — an unverified sender makes every
        # notify_handler invoke raise at runtime.
        "SES_SENDER":            os.environ.get("SES_SENDER", ""),
        "SES_OVERRIDE_RECIPIENT": os.environ.get("SES_OVERRIDE_RECIPIENT", ""),
    }
    if not env_base["SES_SENDER"]:
        print("[warn]   SES_SENDER is not set — notify_handler emails will FAIL at runtime.")
        print("        Set SES_SENDER to a SES-verified address in .env and re-run.")

    fn_arns = {}

    LAMBDA_TIMEOUTS = {"issue": 60, "result": 90}

    print(f"\n== Deploying workflow Lambdas (account {args.account})")
    for py_filename, (suffix, handler_str, needs_crypto, role_key) in HANDLERS.items():
        py_file  = LAMBDAS_DIR / py_filename
        fn       = _fn_name(suffix, args.env)
        zip_b    = _zip_handler(py_file, needs_crypto)

        if args.role_arn:
            handler_role_arn = args.role_arn
        else:
            handler_role_arn = _ensure_lambda_role(iam, role_key, args.account, args.env, args.region)

        env_vars = dict(env_base)
        # Wire inter-Lambda references
        env_vars["NOTIFY_FUNCTION"]   = _fn_name("notify",   args.env)
        env_vars["RESULT_FUNCTION"]   = _fn_name("result",   args.env)
        env_vars["PURGE_FUNCTION"]    = _fn_name("purge",    args.env)
        env_vars["ISSUE_FUNCTION"]    = _fn_name("issue",    args.env)

        timeout = LAMBDA_TIMEOUTS.get(suffix, 30)
        _deploy_lambda(lam, fn, handler_role_arn, handler_str, zip_b, env_vars, timeout=timeout)
        arn = lam.get_function(FunctionName=fn)["Configuration"]["FunctionArn"]
        fn_arns[suffix] = arn
        if suffix in ("applications", "upload", "apply", "employee", "reviewer"):
            _allow_apigw(lam, fn, args.account, args.api_id)

    # Deploy expiry Lambda (crypto_core/expiry_lambda.py)
    print(f"\n== Deploying expiry Lambda")
    expiry_suffix, expiry_handler_str, _, expiry_role_key = EXPIRY_HANDLER
    expiry_fn = _fn_name(expiry_suffix, args.env)
    expiry_py = CRYPTO_CORE / "expiry_lambda.py"
    expiry_zip = _zip_crypto_handler(expiry_py)
    expiry_env = {
        "MAPPING_TABLE_NAME": dynamodb_table("mapping", args.env),
    }
    if args.role_arn:
        expiry_role_arn = args.role_arn
    else:
        expiry_role_arn = _ensure_lambda_role(iam, expiry_role_key, args.account, args.env, args.region)
    _deploy_lambda(lam, expiry_fn, expiry_role_arn, expiry_handler_str,
                   expiry_zip, expiry_env)
    _ensure_expiry_schedule(events, lam, expiry_fn, expiry_role_arn, args.env, args.account)

    # Allow result_handler to invoke issue_handler
    _allow_lambda_invoke(
        lam, _fn_name("issue", args.env),
        fn_arns.get("result", f"arn:aws:lambda:{args.region}:{args.account}:function:credit-cert-result-{args.env}"),
        f"invoke-from-result-{args.env}",
    )

    # Allow reviewer_handler to invoke result, purge, notify
    reviewer_arn = fn_arns.get("reviewer")
    if reviewer_arn:
        for target_suffix, sid in (
            ("result", f"invoke-from-reviewer-result-{args.env}"),
            ("purge", f"invoke-from-reviewer-purge-{args.env}"),
            ("notify", f"invoke-from-reviewer-notify-{args.env}"),
        ):
            _allow_lambda_invoke(
                lam, _fn_name(target_suffix, args.env),
                reviewer_arn, sid,
            )
        print(f"[wired]   reviewer -> result/purge/notify invoke permissions")

    apply_arn = fn_arns.get("apply")
    result_arn = fn_arns.get("result")
    notify_fn = _fn_name("notify", args.env)
    if apply_arn:
        _allow_lambda_invoke(lam, notify_fn, apply_arn, f"invoke-from-apply-notify-{args.env}")
    if result_arn:
        _allow_lambda_invoke(lam, notify_fn, result_arn, f"invoke-from-result-notify-{args.env}")
    if apply_arn or result_arn:
        print(f"[wired]   apply/result -> notify invoke permissions")

    print(f"\n== Setting up Cognito authorizer")
    auth_id = _get_or_create_cognito_authorizer(
        apigw, args.api_id, args.cognito_pool_id, args.account, args.region)

    print(f"\n== Adding API Gateway routes")
    res_map = _get_resource_map(apigw, args.api_id)
    root_id = res_map["/"]
    v1_id   = res_map.get("/v1") or _ensure_resource(
        apigw, args.api_id, root_id, "v1")

    for method, path_parts in ROUTES:
        parent = v1_id
        full_path = "/v1"
        for part in path_parts[1:]:
            full_path += f"/{part}"
            parent = res_map.get(full_path) or _ensure_resource(
                apigw, args.api_id, parent, part)
            res_map[full_path] = parent

        route_key = f"{method} {'/'.join(path_parts)}"
        suffix    = ROUTE_LAMBDA.get((method, "/".join(path_parts)))
        if not suffix:
            print(f"[skip]    no Lambda mapped for {route_key}")
            continue

        _ensure_method(apigw, args.api_id, parent, method, auth_id)
        _ensure_integration(apigw, args.api_id, parent, method,
                            fn_arns[suffix])
        print(f"[wired]   {method:6s} /{'/'.join(path_parts)}"
              f" -> credit-cert-{suffix}-{args.env}")

    stage = args.env
    print(f"\n== Deploying API Gateway stage '{stage}'")
    apigw.create_deployment(restApiId=args.api_id, stageName=stage)
    print(f"[deployed] stage {stage}")

    invoke = (f"https://{args.api_id}.execute-api."
              f"{args.region}.amazonaws.com/{stage}")
    print(f"\nDone.")
    print(f"  API URL : {invoke}")
    print(f"\nNew routes:")
    for method, path_parts in ROUTES:
        print(f"  {method:6s} {invoke}/{'/'.join(path_parts)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
