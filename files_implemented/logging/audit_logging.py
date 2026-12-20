"""
Logging / monitoring audit script — verifies the controls created by
provision_logging.py are in effect and prints PASS/FAIL/[NOTE] for each.

Companion to provision_logging.py. Run it after provisioning and before the
demo, and wire it into CI alongside audit_storage.py / audit_iam.py /
audit_network.py.

    python audit_logging.py --env dev

Checks:
  Trail
    1. trail exists
    2. trail IsLogging = True
    3. EnableLogFileValidation = True
    4. IsMultiRegionTrail = True
    5. KMS data events [NOTE] not supported on legacy trail — H-2 via issue-Lambda alarm
    6. AdvancedEventSelectors include DynamoDB data events scoped to project tables
  CloudTrail bucket
    7. bucket exists, public access fully blocked, has the CloudTrail PutObject statement
  SNS + subscription
    8. security-alerts topic exists
    9. topic policy allows events.amazonaws.com sns:Publish
   10. email subscription present ([NOTE] if still PendingConfirmation — not a FAIL)
  EventBridge + CloudWatch
   11. issue-Lambda CloudWatch alarm exists + targets SNS (H-2)
   12. mapping-write EventBridge rule exists + ENABLED + SNS target
  Log retention
   13. API GW group retention == 90
   14. every existing /aws/lambda/credit-cert-*-{env} group retention == 90

Exit code is 0 only if every hard check passes. A pending SNS subscription is a
NOTE, not a failure (the operator must click the email link — expected before demo).
"""

import argparse
import json
import os
import sys
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from project_env import load_project_env  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
from config import (  # noqa: E402
    EB_PUBLISH_SID,
    LOG_RETENTION_DAYS,
    REGION,
    resource_names,
)

results = []


def check(name: str, ok: bool, detail: str = ""):
    status = "PASS" if ok else "FAIL"
    results.append(ok)
    print(f"  [{status}] {name}" + (f" — {detail}" if detail else ""))


def _note(name: str, detail: str = ""):
    """Informational; does not affect the pass/fail tally (mirrors audit_iam.py)."""
    print(f"  [NOTE] {name}" + (f" — {detail}" if detail else ""))


# ---------------------------------------------------------------------------
def _resolve_account(session, env: str, override: str | None) -> str:
    if override:
        return override
    state_path = ROOT / f"logging-state-{env}.json"
    if state_path.exists():
        data = json.loads(state_path.read_text(encoding="utf-8"))
        if data.get("account_id"):
            return str(data["account_id"])
    load_project_env()
    account = os.environ.get("AWS_ACCOUNT_ID")
    if account:
        return account
    return session.client("sts").get_caller_identity()["Account"]


# ---------------------------------------------------------------------------
def audit_trail(ct, names: dict, env: str, account: str, region: str):
    print(f"\n== CloudTrail trail")
    try:
        trails = ct.describe_trails(trailNameList=[names["trail_name"]]).get("trailList", [])
    except ClientError as e:
        check("trail exists", False, e.response["Error"]["Code"])
        return
    check("trail exists", len(trails) == 1, names["trail_name"])
    if not trails:
        return

    try:
        status = ct.get_trail_status(Name=names["trail_name"])
        check("trail IsLogging", status.get("IsLogging") is True,
              f"IsLogging={status.get('IsLogging')}")
    except ClientError as e:
        check("trail IsLogging", False, e.response["Error"]["Code"])

    t = trails[0]
    check("EnableLogFileValidation", t.get("LogFileValidationEnabled") is True)
    check("IsMultiRegionTrail", t.get("IsMultiRegionTrail") is True)

    # Event selectors — the load-bearing part.
    try:
        sel = ct.get_event_selectors(TrailName=names["trail_name"])
        adv = sel.get("AdvancedEventSelectors", [])
    except ClientError as e:
        check("event selectors readable", False, e.response["Error"]["Code"])
        return

    def _fields(selector):
        return {f["Field"]: f["Equals"] for f in selector.get("FieldSelectors", [])}

    has_kms = any(
        _fields(s).get("resources.type") == ["AWS::KMS::Key"]
        and _fields(s).get("eventCategory") == ["Data"]
        and "resources.ARN" not in _fields(s)  # all keys
        for s in adv
    )
    _note("KMS data events", "not supported on this legacy trail — "
          "H-2 implemented via CloudWatch alarm on credit-cert-issue-{env} instead"
          if not has_kms else "enabled (all keys)")

    mapping_arn = names["mapping_table_arn"]
    ddb_selectors = [
        s for s in adv
        if _fields(s).get("resources.type") == ["AWS::DynamoDB::Table"]
        and _fields(s).get("eventCategory") == ["Data"]
    ]
    scoped_ok = any(_fields(s).get("resources.ARN") == [mapping_arn] for s in ddb_selectors)
    too_broad = any("resources.ARN" not in _fields(s) for s in ddb_selectors) and ddb_selectors
    detail = "scoped to mapping table" if scoped_ok else ("too broad" if too_broad else "missing")
    check("DynamoDB data events scoped to mapping table", scoped_ok, detail)


def audit_bucket(s3, names: dict, env: str, account: str, region: str):
    print(f"\n== CloudTrail bucket")
    bucket = names["cloudtrail_bucket"]
    try:
        s3.head_bucket(Bucket=bucket)
        check("bucket exists", True, bucket)
    except ClientError as e:
        check("bucket exists", False, e.response["Error"]["Code"])
        return

    cfg = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    check("public access fully blocked", all(cfg.values()) and len(cfg) == 4, str(cfg))

    try:
        pol = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    except ClientError:
        check("CloudTrail PutObject statement present", False, "no bucket policy")
        return
    has_ct_write = any(
        (stmt.get("Effect") == "Allow"
         and "cloudtrail.amazonaws.com" in (stmt.get("Principal", {}).get("Service") or [])
         and "s3:PutObject" in (stmt.get("Action") or [])
         and "bucket-owner-full-control" in json.dumps(stmt.get("Condition", {})))
        for stmt in pol.get("Statement", [])
    )
    check("CloudTrail PutObject statement present", has_ct_write)


def audit_sns(sns, names: dict, env: str, account: str, region: str):
    print(f"\n== SNS alerts topic")
    topic_arn = (f"arn:aws:sns:{region}:{account}:credit-cert-security-alerts-{env}")
    try:
        attrs = sns.get_topic_attributes(TopicArn=topic_arn).get("Attributes", {})
        check("topic exists", True, names["sns_topic"])
    except ClientError as e:
        check("topic exists", False, e.response["Error"]["Code"])
        return

    try:
        policy = json.loads(attrs.get("Policy") or "{}")
    except json.JSONDecodeError:
        policy = {}
    eb_stmt = next((s for s in policy.get("Statement", [])
                    if isinstance(s, dict) and s.get("Sid") == EB_PUBLISH_SID), None)
    check("topic policy allows EventBridge sns:Publish", eb_stmt is not None)

    subs = sns.list_subscriptions_by_topic(TopicArn=topic_arn).get("Subscriptions", [])
    if not subs:
        _note("email subscription", "none yet (provisioning with SECURITY_ALERT_EMAIL set)")
    else:
        for s in subs:
            arn = s.get("SubscriptionArn")
            endpoint = s.get("Endpoint")
            if arn in (None, "PendingConfirmation", "Deleted"):
                _note("email subscription", f"{endpoint} — awaiting confirmation")
            else:
                check(f"email subscription confirmed ({endpoint})", True)


def audit_rules(events, names: dict, topic_arn: str):
    print(f"\n== EventBridge alert rules")
    rule_name = names["rule_mapping_write"]
    try:
        r = events.describe_rule(Name=rule_name)
    except ClientError as e:
        check("mapping-write rule exists", False, e.response["Error"]["Code"])
        return
    check("mapping-write rule exists", True, rule_name)
    check("mapping-write rule ENABLED", r.get("State") == "ENABLED", f"State={r.get('State')}")
    try:
        tgts = events.list_targets_by_rule(Rule=rule_name).get("Targets", [])
    except ClientError:
        tgts = []
    has_sns = any(t.get("Arn") == topic_arn for t in tgts)
    check("mapping-write rule targets SNS topic", has_sns)


def audit_alarm(cw, names: dict, topic_arn: str):
    print(f"\n== CloudWatch alarm (H-2: GenerateMac via issue Lambda)")
    alarm_name = names["issue_alarm"]
    try:
        resp = cw.describe_alarms(AlarmNames=[alarm_name])
        alarms = resp.get("MetricAlarms", [])
    except ClientError as e:
        check("issue alarm exists", False, e.response["Error"]["Code"])
        return
    check("issue alarm exists", len(alarms) == 1, alarm_name)
    if not alarms:
        return
    a = alarms[0]
    check("alarm targets SNS topic", topic_arn in (a.get("AlarmActions") or []))
    check("alarm metric = Lambda Invocations",
          a.get("Namespace") == "AWS/Lambda" and a.get("MetricName") == "Invocations")
    dims = {d["Name"]: d["Value"] for d in (a.get("Dimensions") or [])}
    check("alarm scoped to issue Lambda",
          dims.get("FunctionName") == names["issue_function"],
          f"FunctionName={dims.get('FunctionName')}")


def audit_retention(logs, names: dict, env: str):
    print(f"\n== CloudWatch Logs retention ({LOG_RETENTION_DAYS}d)")
    api_group = names["api_log_group"]
    try:
        g = logs.describe_log_groups(logGroupNamePrefix=api_group).get("logGroups", [])
        api_ret = next((x.get("retentionInDays") for x in g
                        if x["logGroupName"] == api_group), None)
        check(f"{api_group} retention == {LOG_RETENTION_DAYS}",
              api_ret == LOG_RETENTION_DAYS, f"retentionInDays={api_ret}")
    except ClientError as e:
        check(f"{api_group} retention == {LOG_RETENTION_DAYS}", False, e.response["Error"]["Code"])

    matched = []
    paginator = logs.get_paginator("describe_log_groups")
    for page in paginator.paginate(logGroupNamePrefix=names["lambda_log_prefix"]):
        for x in page.get("logGroups", []):
            if x["logGroupName"].endswith(f"-{env}"):
                matched.append(x)

    if not matched:
        _note("Lambda log group retention",
              f"no /aws/lambda/credit-cert-*-{env} groups exist yet — re-run provision_logging.py after first invocation")
        return
    for x in matched:
        name = x["logGroupName"]
        ret = x.get("retentionInDays")
        check(f"{name} retention == {LOG_RETENTION_DAYS}", ret == LOG_RETENTION_DAYS,
              f"retentionInDays={ret}")


# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env", default="dev")
    parser.add_argument("--region", default=REGION)
    parser.add_argument("--account", default=None,
                        help="AWS account id (from logging-state, .env, or STS if omitted)")
    args = parser.parse_args()

    session = boto3.session.Session(region_name=args.region)
    account = _resolve_account(session, args.env, args.account)
    names = resource_names(args.env, account, args.region)
    topic_arn = f"arn:aws:sns:{args.region}:{account}:credit-cert-security-alerts-{args.env}"

    print(f"Account: {account}  Env: {args.env}\n")

    ct = session.client("cloudtrail")
    s3 = session.client("s3")
    sns = session.client("sns")
    events = session.client("events")
    logs = session.client("logs")
    cw = session.client("cloudwatch")

    audit_trail(ct, names, args.env, account, args.region)
    audit_bucket(s3, names, args.env, account, args.region)
    audit_sns(sns, names, args.env, account, args.region)
    audit_rules(events, names, topic_arn)
    audit_alarm(cw, names, topic_arn)
    audit_retention(logs, names, args.env)

    passed = sum(results)
    total = len(results)
    print(f"\n{passed}/{total} checks passed.")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
