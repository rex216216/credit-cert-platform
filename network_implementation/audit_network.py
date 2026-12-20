"""
Network security audit script..

Companion to provision_network.py: verifies API Gateway, Lambdas, usage plans,
and bank registry are configured. Exit code 0 only when all checks pass.

    python audit_network.py --env dev
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

from config import REGION, STAGE, resource_names

ROOT = Path(__file__).resolve().parent
results: list[bool] = []


def check(name: str, ok: bool, detail: str = ""):
  status = "PASS" if ok else "FAIL"
  results.append(ok)
  suffix = f" — {detail}" if detail else ""
  print(f"  [{status}] {name}{suffix}")


def audit_bank_registry(ddb, table_name: str):
  print(f"\n== DynamoDB: {table_name}")
  try:
    desc = ddb.describe_table(TableName=table_name)["Table"]
    check("table exists", True)
    sse = desc.get("SSEDescription", {})
    check(
      "encryption at rest",
      sse.get("Status") == "ENABLED",
      f"status={sse.get('Status')}",
    )
    gsi_names = {
      g["IndexName"] for g in desc.get("GlobalSecondaryIndexes", [])
    }
    check(
      "api_key_id GSI exists",
      "api_key_id-index" in gsi_names,
    )
  except ClientError:
    check("table exists", False)
    return

  try:
    ddb_resource = boto3.resource("dynamodb", region_name=ddb.meta.region_name)
    table = ddb_resource.Table(table_name)
    item = table.get_item(Key={"bank_id": "BANK-DEMO-01"}).get("Item")
    if item:
      check("demo bank row exists", True)
      check(
        "demo bank has api_key_id",
        bool(item.get("api_key_id")),
        item.get("api_key_id", "")[:12],
      )
    else:
      check("demo bank row exists", False, "BANK-DEMO-01 not found")
  except ClientError as e:
    check("demo bank row readable", False, str(e)[:80])


def audit_lambda(lam, name: str):
  print(f"\n== Lambda: {name}")
  try:
    cfg = lam.get_function(FunctionName=name)["Configuration"]
    check("function exists", True, f"runtime={cfg.get('Runtime')}")
    check("timeout >= 10s", cfg.get("Timeout", 0) >= 10)
    vpc = cfg.get("VpcConfig", {})
    if vpc.get("VpcId"):
      check("VPC attached", True, vpc["VpcId"])
  except ClientError:
    check("function exists", False)


def audit_api(apigw, names: dict, stage: str, region: str):
  print(f"\n== API Gateway: {names['api_name']}")
  apis = apigw.get_rest_apis().get("items", [])
  api = next((a for a in apis if a.get("name") == names["api_name"]), None)
  if not api:
    check("REST API exists", False)
    return None
  api_id = api["id"]
  check("REST API exists", True, api_id)

  try:
    apigw.get_stage(restApiId=api_id, stageName=stage)
    check(f"stage '{stage}' deployed", True)
  except ClientError:
    check(f"stage '{stage}' deployed", False)

  resources = apigw.get_resources(restApiId=api_id)["items"]
  verify_res = next((r for r in resources if r.get("path") == "/v1/verify"), None)
  health_res = next((r for r in resources if r.get("path") == "/v1/health"), None)

  if verify_res:
    try:
      method = apigw.get_method(
        restApiId=api_id,
        resourceId=verify_res["id"],
        httpMethod="POST",
      )
      check("POST /v1/verify exists", True)
      check(
        "verify requires API key",
        method.get("apiKeyRequired") is True,
      )
      check(
        "verify has custom authorizer",
        method.get("authorizationType") == "CUSTOM",
      )
      integration = apigw.get_integration(
        restApiId=api_id,
        resourceId=verify_res["id"],
        httpMethod="POST",
      )
      check(
        "verify integrates with Lambda",
        integration.get("type") == "AWS_PROXY",
        integration.get("uri", "")[:60],
      )
    except ClientError:
      check("POST /v1/verify exists", False)
  else:
    check("POST /v1/verify resource exists", False)

  if health_res:
    try:
      apigw.get_method(
        restApiId=api_id, resourceId=health_res["id"], httpMethod="GET"
      )
      check("GET /v1/health exists", True)
    except ClientError:
      check("GET /v1/health exists", False)
  else:
    check("GET /v1/health resource exists", False)

  auths = apigw.get_authorizers(restApiId=api_id).get("items", [])
  check("bank authorizer configured", any(a.get("type") == "REQUEST" for a in auths))

  plans = apigw.get_usage_plans().get("items", [])
  plan = next((p for p in plans if p.get("name") == names["usage_plan"]), None)
  if plan:
    check("usage plan exists", True, names["usage_plan"])
    detail = apigw.get_usage_plan(usagePlanId=plan["id"])
    throttle = detail.get("throttle", {})
    check(
      "usage plan has throttle",
      throttle.get("rateLimit", 0) > 0,
      f"rate={throttle.get('rateLimit')}",
    )
    keys = apigw.get_usage_plan_keys(usagePlanId=plan["id"]).get("items", [])
    check("usage plan has API key", len(keys) > 0)
  else:
    check("usage plan exists", False)

  keys = apigw.get_api_keys().get("items", [])
  check(
    "demo API key exists",
    any(k.get("name") == names["api_key_name"] for k in keys),
  )

  return api_id


def audit_waf(wafv2, stage_arn: str | None, waf_acl_arn: str | None, env: str):
  print(f"\n== WAF (optional): credit-cert-waf-{env}")
  if not stage_arn:
    check("WAF stage ARN available", False, "skip — no API stage")
    return
  if not waf_acl_arn:
    check("WAF configured", False, "not in state (ok if --with-waf not used)")
    return
  try:
    resp = wafv2.get_web_acl_for_resource(ResourceArn=stage_arn)
    acl = resp.get("WebACL") or {}
    check(
      "WAF associated with API stage",
      acl.get("ARN") == waf_acl_arn or bool(acl.get("Id")),
      acl.get("Name", waf_acl_arn[:40]),
    )
  except ClientError as e:
    check("WAF associated with API stage", False, str(e)[:80])


def audit_state_file(state: dict | None):
  print("\n== Local state file")
  if not state:
    check("network-state file present", False, "optional local helper")
    return
  check("network-state file present", True)
  check(
    "state stores api_key_id not raw secret",
    "api_key_id" in state and "api_key_value" not in state,
  )


def audit_vpc(ec2, names: dict):
  print(f"\n== VPC (optional): {names['vpc_name']}")
  vpcs = ec2.describe_vpcs(
    Filters=[{"Name": "tag:Name", "Values": [names["vpc_name"]]}]
  )["Vpcs"]
  if not vpcs:
    check("VPC provisioned", False, "not found (ok if --with-vpc not used)")
    return
  vpc_id = vpcs[0]["VpcId"]
  check("VPC exists", True, vpc_id)
  subs = ec2.describe_subnets(
    Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
  )["Subnets"]
  check("has public + private subnets", len(subs) >= 2, f"count={len(subs)}")
  eps = ec2.describe_vpc_endpoints(
    Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
  )["VpcEndpoints"]
  check("VPC endpoints configured", len(eps) >= 1, f"count={len(eps)}")


def smoke_health(invoke_url: str | None):
  print("\n== Smoke test")
  if not invoke_url:
    check("invoke URL available", False)
    return
  try:
    import urllib.request

    url = f"{invoke_url.rstrip('/')}/v1/health"
    with urllib.request.urlopen(url, timeout=10) as resp:
      body = resp.read().decode()
      check("GET /v1/health returns 200", resp.status == 200, body[:80])
  except Exception as e:
    check("GET /v1/health returns 200", False, str(e))


def main():
  parser = argparse.ArgumentParser(description=__doc__)
  parser.add_argument("--env", default="dev")
  parser.add_argument("--region", default=REGION)
  parser.add_argument("--stage", default=STAGE)
  parser.add_argument("--skip-smoke", action="store_true")
  args = parser.parse_args()

  names = resource_names(args.env)
  session = boto3.session.Session(region_name=args.region)
  lam = session.client("lambda")
  apigw = session.client("apigateway")
  ddb = session.client("dynamodb")
  ec2 = session.client("ec2")
  wafv2 = session.client("wafv2")

  state_file = ROOT / f"network-state-{args.env}.json"
  state = None
  invoke_url = None
  waf_acl_arn = None
  if state_file.exists():
    state = json.loads(state_file.read_text(encoding="utf-8"))
    invoke_url = state.get("invoke_url")
    waf_acl_arn = state.get("waf_acl_arn")

  audit_bank_registry(ddb, names["bank_registry_table"])
  audit_lambda(lam, names["verify_lambda"])
  audit_lambda(lam, names["authorizer_lambda"])
  api_id = audit_api(apigw, names, args.stage, args.region)
  if api_id and not invoke_url:
    invoke_url = (
      f"https://{api_id}.execute-api.{args.region}.amazonaws.com/{args.stage}"
    )
  stage_arn = None
  if api_id:
    stage_arn = (
      f"arn:aws:apigateway:{args.region}::/restapis/{api_id}/stages/{args.stage}"
    )
  audit_waf(wafv2, stage_arn, waf_acl_arn, args.env)
  audit_state_file(state)
  audit_vpc(ec2, names)

  if not args.skip_smoke:
    smoke_health(invoke_url)

  passed = sum(results)
  total = len(results)
  print(f"\n{passed}/{total} checks passed.")
  return 0 if passed == total else 1


if __name__ == "__main__":
  sys.exit(main())
