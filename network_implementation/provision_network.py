"""
Network provisioning script..

Creates the Bank Verify API perimeter (DESIGN.md §4.6, §6):

  - DynamoDB bank registry table (IP allowlist + API key mapping)
  - Verify Lambda + Authorizer Lambda
  - API Gateway REST API: POST /v1/verify, GET /v1/health
  - Usage plan + API key (rate limiting per bank credential)
  - CloudWatch access logs

Run after storage provisioning:

    python provision_network.py --env dev

Optional VPC layer (W3 Lab 2/3/4):

    python provision_network.py --env dev --with-vpc

Use real crypto verify handler (bundles crypto_core):

    python provision_network.py --env dev --use-crypto

Audit:

    python audit_network.py --env dev
"""

from __future__ import annotations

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

from config import (
    DAILY_QUOTA,
    REGION,
    STAGE,
    THROTTLE_BURST,
    THROTTLE_RATE,
    resource_names,
)

ROOT = Path(__file__).resolve().parent
LAMBDAS_DIR = ROOT / "lambdas"
CRYPTO_CORE_DIR = ROOT.parent / "files_implemented" / "crypto_core"


# ---------------------------------------------------------------------------
# Packaging
# ---------------------------------------------------------------------------


def _zip_files(files: dict[str, Path]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for arcname, path in files.items():
            zf.write(path, arcname)
    return buf.getvalue()


def _stub_zip() -> bytes:
    return _zip_files({"stub_handler.py": LAMBDAS_DIR / "stub_handler.py"})


def _authorizer_zip() -> bytes:
    return _zip_files({"authorizer_handler.py": LAMBDAS_DIR / "authorizer_handler.py"})


def _verify_zip() -> bytes:
    files = {"verify_handler.py": LAMBDAS_DIR / "verify_handler.py"}
    for name in (
        "certificate.py",
        "kms_client.py",
        "mapping_store.py",
        "service.py",
    ):
        path = CRYPTO_CORE_DIR / name
        if not path.exists():
            raise FileNotFoundError(
                f"crypto_core module missing: {path}. Run with --stub-only or add crypto_core."
            )
        files[name] = path
    return _zip_files(files)


# ---------------------------------------------------------------------------
# IAM roles (minimal; replace with tighter IAM policies)
# ---------------------------------------------------------------------------


def _trust_policy() -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                }
            ],
        }
    )


def _ensure_role(iam, role_name: str, policy_doc: dict) -> str:
    try:
        role = iam.get_role(RoleName=role_name)["Role"]
        print(f"[exists]  IAM role {role_name}")
        return role["Arn"]
    except ClientError as e:
        if e.response["Error"]["Code"] != "NoSuchEntity":
            raise
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=_trust_policy(),
        Description=f"Credit cert network layer - {role_name}",
    )["Role"]
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName=f"{role_name}-inline",
        PolicyDocument=json.dumps(policy_doc),
    )
    print(f"[created] IAM role {role_name}")
    time.sleep(10)
    return role["Arn"]


def _verify_role_policy(region: str, account: str, mapping_table: str) -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "logs:CreateLogGroup",
                    "logs:CreateLogStream",
                    "logs:PutLogEvents",
                ],
                "Resource": "arn:aws:logs:*:*:*",
            },
            {
                "Effect": "Allow",
                "Action": ["dynamodb:GetItem"],
                "Resource": f"arn:aws:dynamodb:{region}:{account}:table/{mapping_table}",
            },
            {
                "Effect": "Allow",
                "Action": ["kms:VerifyMac"],
                "Resource": "*",
            },
            {
                "Effect": "Allow",
                "Action": [
                    "ec2:CreateNetworkInterface",
                    "ec2:DescribeNetworkInterfaces",
                    "ec2:DeleteNetworkInterface",
                ],
                "Resource": "*",
            },
        ],
    }


def _authorizer_role_policy(region: str, account: str, bank_table: str) -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "logs:CreateLogGroup",
                    "logs:CreateLogStream",
                    "logs:PutLogEvents",
                ],
                "Resource": "arn:aws:logs:*:*:*",
            },
            {
                "Effect": "Allow",
                "Action": ["dynamodb:Query"],
                "Resource": f"arn:aws:dynamodb:{region}:{account}:table/{bank_table}",
            },
        ],
    }


# ---------------------------------------------------------------------------
# DynamoDB bank registry
# ---------------------------------------------------------------------------


def create_bank_registry_table(ddb, table_name: str):
    try:
        ddb.create_table(
            TableName=table_name,
            AttributeDefinitions=[
                {"AttributeName": "bank_id", "AttributeType": "S"},
                {"AttributeName": "api_key_id", "AttributeType": "S"},
            ],
            KeySchema=[{"AttributeName": "bank_id", "KeyType": "HASH"}],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "api_key_id-index",
                    "KeySchema": [{"AttributeName": "api_key_id", "KeyType": "HASH"}],
                    "Projection": {"ProjectionType": "ALL"},
                }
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
        if e.response["Error"]["Code"] != "ResourceInUseException":
            raise
        print(f"[exists]  DynamoDB table {table_name}")


def seed_demo_bank(
    ddb_resource,
    table_name: str,
    api_key_id: str,
    allowed_ips: list,
):
    """Write the demo bank's registry row.

    Stores only the API *key id* (api_key_id GSI) — never the raw
    api_key_value. The authorizer resolves the bank via the GSI alone, so a
    DynamoDB read on this table cannot leak a usable bank credential.
    """
    table = ddb_resource.Table(table_name)
    table.put_item(
        Item={
            "bank_id": "BANK-DEMO-01",
            "api_key_id": api_key_id,
            "allowed_source_ips": allowed_ips,
            "client_cert_subject": "",
            "status": "active",
        }
    )
    print(
        f"[seeded]  demo bank BANK-DEMO-01 (api_key_id={api_key_id}) IPs {allowed_ips}"
    )


# ---------------------------------------------------------------------------
# Lambda
# ---------------------------------------------------------------------------


def _wait_lambda_ready(lam, name: str, max_attempts: int = 12) -> None:
    for _ in range(max_attempts):
        resp = lam.get_function(FunctionName=name)
        state = resp["Configuration"].get("LastUpdateStatus", "Successful")
        if state == "Successful":
            return
        if state == "Failed":
            raise RuntimeError(f"Lambda {name} update failed")
        time.sleep(5)
    raise RuntimeError(f"Lambda {name} not ready after {max_attempts} attempts")


def _create_or_update_lambda(
    lam,
    name: str,
    role_arn: str,
    handler: str,
    zip_bytes: bytes,
    env_vars: dict,
    region: str,
    vpc_config: dict | None = None,
):
    kwargs = {
        "FunctionName": name,
        "Runtime": "python3.12",
        "Role": role_arn,
        "Handler": handler,
        "Code": {"ZipFile": zip_bytes},
        "Timeout": 15,
        "Environment": {"Variables": env_vars},
    }
    if vpc_config:
        kwargs["VpcConfig"] = vpc_config

    update_kwargs = {
        "FunctionName": name,
        "Role": role_arn,
        "Handler": handler,
        "Timeout": 15,
        "Environment": {"Variables": env_vars},
    }
    if vpc_config:
        update_kwargs["VpcConfig"] = vpc_config

    try:
        lam.get_function(FunctionName=name)
        for attempt in range(5):
            try:
                lam.update_function_code(FunctionName=name, ZipFile=zip_bytes)
                _wait_lambda_ready(lam, name)
                lam.update_function_configuration(**update_kwargs)
                _wait_lambda_ready(lam, name)
                print(f"[updated] Lambda {name}")
                return
            except ClientError as e:
                if (
                    e.response["Error"]["Code"] == "ResourceConflictException"
                    and attempt < 4
                ):
                    time.sleep(5 * (attempt + 1))
                    continue
                raise
    except ClientError as e:
        if e.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        lam.create_function(**kwargs)
        print(f"[created] Lambda {name}")
        waiter = lam.get_waiter("function_active")
        waiter.wait(FunctionName=name)


def _allow_apigw_invoke(lam, function_name: str, account: str, region: str):
    sid = f"apigw-invoke-{function_name}"
    try:
        lam.add_permission(
            FunctionName=function_name,
            StatementId=sid,
            Action="lambda:InvokeFunction",
            Principal="apigateway.amazonaws.com",
            SourceArn=f"arn:aws:execute-api:{region}:{account}:*/*",
        )
    except ClientError as e:
        if e.response["Error"]["Code"] != "ResourceConflictException":
            raise


# ---------------------------------------------------------------------------
# API Gateway
# ---------------------------------------------------------------------------


def _get_or_create_rest_api(apigw, name: str) -> str:
    apis = apigw.get_rest_apis().get("items", [])
    for api in apis:
        if api.get("name") == name:
            print(f"[exists]  REST API {name} ({api['id']})")
            return api["id"]
    resp = apigw.create_rest_api(
        name=name,
        description="Credit Rating Certificate — Bank Verify API",
        endpointConfiguration={"types": ["REGIONAL"]},
    )
    api_id = resp["id"]
    print(f"[created] REST API {name} ({api_id})")
    return api_id


def _get_root_id(apigw, api_id: str) -> str:
    resources = apigw.get_resources(restApiId=api_id)["items"]
    for r in resources:
        if r["path"] == "/":
            return r["id"]
    raise RuntimeError("API root resource not found")


def _ensure_resource(apigw, api_id: str, parent_id: str, path_part: str) -> str:
    resources = apigw.get_resources(restApiId=api_id)["items"]
    full = None
    for r in resources:
        if r.get("pathPart") == path_part and r.get("parentId") == parent_id:
            return r["id"]
    resp = apigw.create_resource(
        restApiId=api_id, parentId=parent_id, pathPart=path_part
    )
    return resp["id"]


def _ensure_method(
    apigw,
    api_id: str,
    resource_id: str,
    http_method: str,
    authorizer_id: str | None = None,
    api_key_required: bool = False,
):
    try:
        apigw.get_method(
            restApiId=api_id, resourceId=resource_id, httpMethod=http_method
        )
    except ClientError:
        kwargs = {
            "restApiId": api_id,
            "resourceId": resource_id,
            "httpMethod": http_method,
            "authorizationType": "CUSTOM" if authorizer_id else "NONE",
            "apiKeyRequired": api_key_required,
        }
        if authorizer_id:
            kwargs["authorizerId"] = authorizer_id
        apigw.put_method(**kwargs)


def _ensure_lambda_integration(
    apigw, api_id: str, resource_id: str, http_method: str, lambda_arn: str, region: str
):
    uri = (
        f"arn:aws:apigateway:{region}:lambda:path/2015-03-31/functions/"
        f"{lambda_arn}/invocations"
    )
    apigw.put_integration(
        restApiId=api_id,
        resourceId=resource_id,
        httpMethod=http_method,
        type="AWS_PROXY",
        integrationHttpMethod="POST",
        uri=uri,
    )


def _ensure_mock_integration(apigw, api_id: str, resource_id: str, http_method: str):
    try:
        apigw.get_integration(
            restApiId=api_id, resourceId=resource_id, httpMethod=http_method
        )
        return
    except ClientError:
        pass
    apigw.put_method_response(
        restApiId=api_id,
        resourceId=resource_id,
        httpMethod=http_method,
        statusCode="200",
    )
    apigw.put_integration(
        restApiId=api_id,
        resourceId=resource_id,
        httpMethod=http_method,
        type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    apigw.put_integration_response(
        restApiId=api_id,
        resourceId=resource_id,
        httpMethod=http_method,
        statusCode="200",
        responseTemplates={"application/json": '{"status":"ok"}'},
    )


def _ensure_authorizer(
    apigw, api_id: str, name: str, authorizer_lambda_arn: str, region: str
) -> str:
    auths = apigw.get_authorizers(restApiId=api_id).get("items", [])
    for a in auths:
        if a.get("name") == name:
            return a["id"]
    uri = (
        f"arn:aws:apigateway:{region}:lambda:path/2015-03-31/functions/"
        f"{authorizer_lambda_arn}/invocations"
    )
    resp = apigw.create_authorizer(
        restApiId=api_id,
        name=name,
        type="REQUEST",
        authorizerUri=uri,
        identitySource="method.request.header.x-api-key",
        authorizerResultTtlInSeconds=0,
    )
    print(f"[created] API authorizer {name}")
    return resp["id"]


def _deploy_api(apigw, api_id: str, stage: str, log_group_arn: str):
    deployment = apigw.create_deployment(restApiId=api_id, stageName=stage)
    try:
        apigw.update_stage(
            restApiId=api_id,
            stageName=stage,
            patchOperations=[
                {
                    "op": "replace",
                    "path": "/*/*/accessLogSettings/destinationArn",
                    "value": log_group_arn,
                },
                {
                    "op": "replace",
                    "path": "/*/*/accessLogSettings/format",
                    "value": json.dumps(
                        {
                            "requestId": "$context.requestId",
                            "ip": "$context.identity.sourceIp",
                            "method": "$context.httpMethod",
                            "path": "$context.path",
                            "status": "$context.status",
                            "apiKeyId": "$context.identity.apiKeyId",
                        }
                    ),
                },
            ],
        )
    except ClientError:
        pass
    print(f"[deployed] stage {stage} (deployment {deployment['id']})")


def _ensure_usage_plan(apigw, name: str, api_id: str, stage: str) -> str:
    plans = apigw.get_usage_plans().get("items", [])
    for p in plans:
        if p.get("name") == name:
            return p["id"]
    resp = apigw.create_usage_plan(
        name=name,
        description="Per-bank verify API throttle (DESIGN.md §4.2)",
        apiStages=[{"apiId": api_id, "stage": stage}],
        throttle={"rateLimit": THROTTLE_RATE, "burstLimit": THROTTLE_BURST},
        quota={"limit": DAILY_QUOTA, "period": "DAY"},
    )
    print(f"[created] Usage plan {name}")
    return resp["id"]


def _ensure_api_key(apigw, name: str, usage_plan_id: str) -> tuple[str, str]:
    keys = apigw.get_api_keys(includeValues=True).get("items", [])
    for k in keys:
        if k.get("name") == name:
            print(f"[exists]  API key {name}")
            return k["id"], k["value"]
    resp = apigw.create_api_key(name=name, enabled=True)
    key_id = resp["id"]
    value = resp["value"]
    apigw.create_usage_plan_key(
        usagePlanId=usage_plan_id, keyId=key_id, keyType="API_KEY"
    )
    print(f"[created] API key {name}")
    return key_id, value


def _ensure_log_group(logs, name: str, region: str, account: str) -> str:
    try:
        logs.create_log_group(logGroupName=name)
        print(f"[created] Log group {name}")
    except ClientError as e:
        if e.response["Error"]["Code"] != "ResourceAlreadyExistsException":
            raise
        print(f"[exists]  Log group {name}")
    return f"arn:aws:logs:{region}:{account}:log-group:{name}"


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env", default="dev")
    parser.add_argument("--region", default=REGION)
    parser.add_argument("--stage", default=STAGE)
    parser.add_argument("--with-vpc", action="store_true")
    parser.add_argument(
        "--use-crypto",
        action="store_true",
        help="Deploy verify_handler with crypto_core (requires mapping table)",
    )
    parser.add_argument(
        "--demo-allowed-ip",
        default="127.0.0.1/32",
        help="CIDR allowlisted for demo bank (set your egress IP; avoid 0.0.0.0/0)",
    )
    parser.add_argument(
        "--with-waf",
        action="store_true",
        help="Attach WAF Web ACL to API Gateway stage",
    )
    parser.add_argument("--verify-role-arn", default=None)
    parser.add_argument("--authorizer-role-arn", default=None)
    args = parser.parse_args()

    names = resource_names(args.env)
    session = boto3.session.Session(region_name=args.region)
    sts = session.client("sts")
    account = sts.get_caller_identity()["Account"]

    # Load project-root .env so LAB_ROLE_ARN / static credentials are honoured
    # even when this script is run standalone (deploy_infra.ps1 already
    # inherits them from the shell).
    try:
        sys.path.insert(0, str(ROOT.parent))
        from project_env import load_project_env

        load_project_env()
    except Exception:
        pass

    iam = session.client("iam")
    lam = session.client("lambda")
    apigw = session.client("apigateway")
    ddb = session.client("dynamodb")
    ddb_resource = session.resource("dynamodb")
    logs = session.client("logs")
    ec2 = session.client("ec2")

    print(f"Region: {args.region}  Account: {account}  Env: {args.env}\n")

    vpc_info = None
    if args.with_vpc:
        from provision_vpc import provision_vpc

        print("-- VPC layer")
        vpc_info = provision_vpc(ec2, names, args.region)
        print()

    print("-- DynamoDB bank registry")
    create_bank_registry_table(ddb, names["bank_registry_table"])
    print()

    print("-- IAM roles")
    lab_role_arn = os.environ.get("LAB_ROLE_ARN") or ""
    if args.verify_role_arn:
        verify_role_arn = args.verify_role_arn
    elif lab_role_arn:
        verify_role_arn = lab_role_arn
    else:
        verify_role_arn = _ensure_role(
            iam,
            names["verify_role"],
            _verify_role_policy(args.region, account, names["mapping_table"]),
        )
    if args.authorizer_role_arn:
        authorizer_role_arn = args.authorizer_role_arn
    elif lab_role_arn:
        authorizer_role_arn = lab_role_arn
    else:
        authorizer_role_arn = _ensure_role(
            iam,
            names["authorizer_role"],
            _authorizer_role_policy(args.region, account, names["bank_registry_table"]),
        )
    print()

    print("-- Lambda functions")
    vpc_config = None
    if vpc_info:
        vpc_config = {
            "SubnetIds": [vpc_info["private_subnet_id"]],
            "SecurityGroupIds": [vpc_info["lambda_security_group_id"]],
        }

    verify_env = {
        "MAPPING_TABLE_NAME": names["mapping_table"],
        "ENV": args.env,
    }
    authorizer_env = {
        "BANK_REGISTRY_TABLE": names["bank_registry_table"],
        "ENV": args.env,
    }

    if args.use_crypto:
        verify_zip = _verify_zip()
        verify_handler = "verify_handler.lambda_handler"
    else:
        verify_zip = _stub_zip()
        verify_handler = "stub_handler.lambda_handler"

    _create_or_update_lambda(
        lam,
        names["verify_lambda"],
        verify_role_arn,
        verify_handler,
        verify_zip,
        verify_env,
        args.region,
        vpc_config,
    )
    _create_or_update_lambda(
        lam,
        names["authorizer_lambda"],
        authorizer_role_arn,
        "authorizer_handler.lambda_handler",
        _authorizer_zip(),
        authorizer_env,
        args.region,
    )
    _allow_apigw_invoke(lam, names["verify_lambda"], account, args.region)
    _allow_apigw_invoke(lam, names["authorizer_lambda"], account, args.region)

    verify_arn = lam.get_function(FunctionName=names["verify_lambda"])["Configuration"][
        "FunctionArn"
    ]
    authorizer_arn = lam.get_function(FunctionName=names["authorizer_lambda"])[
        "Configuration"
    ]["FunctionArn"]
    print()

    print("-- API Gateway")
    api_id = _get_or_create_rest_api(apigw, names["api_name"])
    root_id = _get_root_id(apigw, api_id)
    v1_id = _ensure_resource(apigw, api_id, root_id, "v1")
    verify_id = _ensure_resource(apigw, api_id, v1_id, "verify")
    health_id = _ensure_resource(apigw, api_id, v1_id, "health")

    authorizer_id = _ensure_authorizer(
        apigw, api_id, "bank-ip-authorizer", authorizer_arn, args.region
    )

    _ensure_method(
        apigw,
        api_id,
        verify_id,
        "POST",
        authorizer_id=authorizer_id,
        api_key_required=True,
    )
    _ensure_lambda_integration(
        apigw, api_id, verify_id, "POST", verify_arn, args.region
    )

    _ensure_method(apigw, api_id, health_id, "GET")
    _ensure_mock_integration(apigw, api_id, health_id, "GET")

    log_arn = _ensure_log_group(logs, names["log_group"], args.region, account)
    _deploy_api(apigw, api_id, args.stage, log_arn)

    usage_plan_id = _ensure_usage_plan(apigw, names["usage_plan"], api_id, args.stage)
    api_key_id, api_key_value = _ensure_api_key(
        apigw, names["api_key_name"], usage_plan_id
    )
    seed_demo_bank(
        ddb_resource,
        names["bank_registry_table"],
        api_key_id,
        [args.demo_allowed_ip],
    )
    print()

    waf_acl_arn = None
    if args.with_waf:
        from provision_waf import provision_waf

        wafv2 = session.client("wafv2")
        stage_arn = (
            f"arn:aws:apigateway:{args.region}::/restapis/{api_id}/stages/{args.stage}"
        )
        waf_acl_arn = provision_waf(wafv2, stage_arn, args.env)
        print(f"[waf]     attached {waf_acl_arn}")
        print()

    invoke_url = (
        f"https://{api_id}.execute-api.{args.region}.amazonaws.com/{args.stage}"
    )
    print("Done. Network resources:")
    print(f"  API invoke URL     {invoke_url}")
    print(f"  POST verify        {invoke_url}/v1/verify")
    print(f"  GET health         {invoke_url}/v1/health")
    print(f"  API key id (demo)  {api_key_id}")
    print(f"  Verify Lambda      {names['verify_lambda']}")
    print(f"  Authorizer Lambda  {names['authorizer_lambda']}")
    print(f"  Bank registry      {names['bank_registry_table']}")
    if vpc_info:
        print(f"  VPC                {vpc_info['vpc_id']}")

    state_file = ROOT / f"network-state-{args.env}.json"
    state_payload = {
        "api_id": api_id,
        "invoke_url": invoke_url,
        "api_key_id": api_key_id,
        "verify_lambda": names["verify_lambda"],
        "authorizer_lambda": names["authorizer_lambda"],
        "bank_registry_table": names["bank_registry_table"],
        "vpc": vpc_info,
    }
    if waf_acl_arn:
        state_payload["waf_acl_arn"] = waf_acl_arn
    state_file.write_text(
        json.dumps(state_payload, indent=2),
        encoding="utf-8",
    )
    print(f"\nState written to {state_file.name}")
    print(f"  API key id (demo)  {api_key_id}")
    print(
        f"  (Retrieve key value from API Gateway console or create_usage_plan_key output)"
    )


if __name__ == "__main__":
    main()
