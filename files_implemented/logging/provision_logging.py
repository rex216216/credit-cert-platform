"""
Logging / monitoring provisioning script — closes audit findings LOG-01 / H-2,
LOG-05, LOG-06 (see DESIGN.md §4.5, §8–§9).

Creates, idempotently:
  * an S3 bucket + CloudTrail bucket policy
  * a multi-region CloudTrail trail with management events + DynamoDB data events
    (mapping table) + S3 object-level data events (4 cert buckets) + Insights
  * an SNS topic (credit-cert-security-alerts-{env}) + a topic policy letting
    EventBridge, CloudWatch, and CloudTrail publish + email subscriptions
  * an EventBridge rule (mapping-table writes) targeting the topic
  * a CloudWatch alarm on the issue Lambda (H-2: kms:GenerateMac detective ctrl)
  * CloudWatch metric filters on the authorizer + verify Lambdas (security sigs)
  * CloudWatch security alarms (auth denial burst, IP denied, exceptions, verify)
  * 90-day retention on the API Gateway access-log group and every
    /aws/lambda/credit-cert-*-{env} CloudWatch log group

Run after provision_network.py / provision_workflow.py (so Lambda log groups
already exist for retention):

    python provision_logging.py --env dev --account <ACCOUNT_ID>

Purely additive: no IAM role/policy changes, no change to kms:GenerateMac
scoping, the verify path, or key-disable logic. It only *observes* GenerateMac
and mapping writes.
"""

import argparse
import json
import os
import sys
import time
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from project_env import load_project_env  # noqa: E402

# config.py lives next to this script.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from config import (  # noqa: E402
    LOG_RETENTION_DAYS,
    METRIC_NAMESPACE,
    REGION,
    advanced_event_selectors,
    cloudtrail_bucket_policy,
    insight_selectors,
    issue_generatemac_alarm,
    mapping_write_event_pattern,
    merge_topic_policy,
    metric_filters,
    resource_names,
    security_alarms,
    sns_topic_policy,
)

TAGS = [{"Key": "project", "Value": "credit-cert"}]


# ---------------------------------------------------------------------------
# S3: CloudTrail log bucket
# ---------------------------------------------------------------------------

def _ensure_cloudtrail_bucket(s3, bucket: str, region: str):
    try:
        if region == "us-east-1":
            s3.create_bucket(Bucket=bucket)
        else:
            s3.create_bucket(
                Bucket=bucket,
                CreateBucketConfiguration={"LocationConstraint": region},
            )
        print(f"[created] CloudTrail bucket {bucket}")
    except ClientError as e:
        if e.response["Error"]["Code"] in ("BucketAlreadyOwnedByYou",):
            print(f"[exists]  CloudTrail bucket {bucket}")
        else:
            raise

    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
        },
    )
    s3.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={"Rules": [{
            "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"},
            "BucketKeyEnabled": True,
        }]},
    )
    s3.put_bucket_versioning(
        Bucket=bucket, VersioningConfiguration={"Status": "Enabled"},
    )
    # BlockPublicPolicy=True blocks *public* policies; CloudTrail's principal is
    # an AWS service, so this policy is allowed.
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(
        cloudtrail_bucket_policy(_env_ctx["env"], _env_ctx["account"], region)))
    try:
        s3.put_bucket_tagging(Bucket=bucket,
            Tagging={"TagSet": TAGS + [{"Key": "env", "Value": _env_ctx["env"]}]})
    except ClientError:
        pass
    print(f"          -> public access blocked, SSE-S3 on, versioning on, CloudTrail policy on")


# ---------------------------------------------------------------------------
# CloudTrail trail
# ---------------------------------------------------------------------------

def _ensure_trail(ct, names: dict, region: str):
    trail_name = names["trail_name"]
    bucket = names["cloudtrail_bucket"]
    existing = ct.describe_trails(trailNameList=[trail_name]).get("trailList", [])
    if existing:
        print(f"[exists]  trail {trail_name}")
    else:
        ct.create_trail(
            Name=trail_name,
            S3BucketName=bucket,
            IncludeGlobalServiceEvents=True,
            IsMultiRegionTrail=True,
            EnableLogFileValidation=True,
            TagsList=TAGS + [{"Key": "env", "Value": _env_ctx["env"]}],
        )
        print(f"[created] trail {trail_name} -> s3://{bucket}")

    # Data events: DynamoDB (mapping table) + S3 (cert buckets) + management.
    selectors = advanced_event_selectors(_env_ctx["env"], _env_ctx["account"], region)
    ct.put_event_selectors(TrailName=trail_name, AdvancedEventSelectors=selectors)
    print(f"          -> management + DynamoDB(all) + S3(cert) + Lambda(all) data events")

    # Insights: anomaly detection on API call rates and error rates.
    try:
        ct.put_insight_selectors(TrailName=trail_name, InsightSelectors=insight_selectors())
        print(f"          -> CloudTrail Insights enabled (call-rate + error-rate)")
    except ClientError as e:
        if "NotSupported" in str(e) or "Validation" in str(e):
            print(f"[skip]    CloudTrail Insights not supported on this trail type")
        else:
            raise

    # Start logging (idempotent).
    try:
        ct.start_logging(Name=trail_name)
    except ClientError as e:
        if "already" not in str(e).lower():
            raise


# ---------------------------------------------------------------------------
# SNS topic + topic policy + email subscription
# ---------------------------------------------------------------------------

def _ensure_sns_topic(sns, names: dict) -> str:
    resp = sns.create_topic(
        Name=names["sns_topic"],
        Tags=TAGS + [{"Key": "env", "Value": _env_ctx["env"]}],
    )
    return resp["TopicArn"]


def _ensure_topic_policy(sns, topic_arn: str, names: dict, region: str):
    try:
        attrs = sns.get_topic_attributes(TopicArn=topic_arn).get("Attributes", {})
        existing = json.loads(attrs.get("Policy") or "{}")
    except (ClientError, json.JSONDecodeError):
        existing = None
    merged = merge_topic_policy(existing, _env_ctx["env"], _env_ctx["account"], region)
    sns.set_topic_attributes(
        TopicArn=topic_arn, AttributeName="Policy", AttributeValue=json.dumps(merged),
    )


def _ensure_email_subscription(sns, topic_arn: str, emails: list):
    # SNS "email" protocol takes ONE endpoint per subscription, so subscribe each
    # recipient separately. `emails` is already split by the caller.
    subs = sns.list_subscriptions_by_topic(TopicArn=topic_arn).get("Subscriptions", [])
    endpoints = {s.get("Endpoint", "").lower(): s.get("SubscriptionArn") for s in subs}
    for email in emails:
        arn = endpoints.get(email.lower())
        if arn is None:
            sns.subscribe(TopicArn=topic_arn, Protocol="email", Endpoint=email)
            print(f"[created] SNS email subscription -> {email}")
        elif arn in ("PendingConfirmation", "Deleted"):
            print(f"[pending] SNS email subscription -> {email} (awaiting confirmation)")
        else:
            print(f"[ok]      SNS email subscription -> {email} (confirmed)")
    if emails:
        print(f"          -> check each inbox and click the AWS confirmation link")


# ---------------------------------------------------------------------------
# EventBridge alert rules
# ---------------------------------------------------------------------------

def _ensure_alert_rule(events, rule_name: str, pattern: dict, topic_arn: str):
    events.put_rule(
        Name=rule_name,
        State="ENABLED",
        EventPattern=json.dumps(pattern),
        Description=f"credit-cert security alert ({rule_name})",
        Tags=TAGS + [{"Key": "env", "Value": _env_ctx["env"]}],
    )
    events.put_targets(
        Rule=rule_name,
        Targets=[{"Id": "sns-target", "Arn": topic_arn}],
    )
    print(f"[ok]      EventBridge rule {rule_name} -> {topic_arn.split(':')[-1]}")


def _ensure_issue_alarm(cw, names: dict, topic_arn: str, env: str, account: str, region: str):
    """H-2 detective control: CloudWatch alarm on the sole kms:GenerateMac Lambda.

    KMS CloudTrail data events are not supported on this account's legacy trail
    (the API rejects resources.type = AWS::KMS::Key), so we alert on invocations
    of credit-cert-issue-{env} instead — the only Lambda that can mint a cert.
    """
    cw.put_metric_alarm(**issue_generatemac_alarm(env, account, region, topic_arn))
    print(f"[ok]      CloudWatch alarm {names['issue_alarm']} (H-2) -> {topic_arn.split(':')[-1]}")


# ---------------------------------------------------------------------------
# CloudWatch metric filters (authorizer + verify security signals)
# ---------------------------------------------------------------------------

def _ensure_metric_filters(logs, env: str):
    """Create metric filters on authorizer and verify log groups."""
    filters = metric_filters(env)
    for mf in filters:
        try:
            logs.put_metric_filter(
                logGroupName=mf["log_group"],
                filterName=mf["filter_name"],
                filterPattern=mf["filter_pattern"],
                metricTransformations=[{
                    "metricName": mf["metric_name"],
                    "metricNamespace": METRIC_NAMESPACE,
                    "metricValue": mf["metric_value"],
                }],
            )
            print(f"[ok]      metric filter {mf['filter_name']}")
        except ClientError as e:
            if e.response["Error"]["Code"] == "ResourceNotFoundException":
                print(f"[skip]    {mf['log_group']} not found yet (deploy Lambdas first)")
            else:
                raise


# ---------------------------------------------------------------------------
# CloudWatch security alarms (auth bursts, IP denials, exceptions, verify)
# ---------------------------------------------------------------------------

def _ensure_security_alarms(cw, env: str, account: str, region: str, topic_arn: str):
    """Create security-signal alarms that fire into SNS."""
    alarms = security_alarms(env, account, region, topic_arn)
    for alarm_kwargs in alarms:
        cw.put_metric_alarm(**alarm_kwargs)
        print(f"[ok]      alarm {alarm_kwargs['AlarmName']} -> {topic_arn.split(':')[-1]}")


# ---------------------------------------------------------------------------
# CloudWatch Logs retention
# ---------------------------------------------------------------------------

def _apply_log_retention(logs, names: dict, env: str):
    configured = []
    # API Gateway access-log group.
    api_group = names["api_log_group"]
    try:
        logs.put_retention_policy(logGroupName=api_group, retentionInDays=LOG_RETENTION_DAYS)
        configured.append(api_group)
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code != "ResourceNotFoundException":
            raise
        print(f"[skip]    {api_group} not found yet")

    # Every credit-cert Lambda log group for this env.
    paginator = logs.get_paginator("describe_log_groups")
    for page in paginator.paginate(logGroupNamePrefix=names["lambda_log_prefix"]):
        for g in page.get("logGroups", []):
            name = g["logGroupName"]
            if not name.endswith(f"-{env}"):
                continue
            try:
                logs.put_retention_policy(logGroupName=name, retentionInDays=LOG_RETENTION_DAYS)
                configured.append(name)
            except ClientError as e:
                if e.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
    print(f"[ok]      {LOG_RETENTION_DAYS}-day retention on {len(configured)} log group(s)")
    for name in configured:
        print(f"            - {name}")


# ---------------------------------------------------------------------------
# Account resolution + main
# ---------------------------------------------------------------------------

_env_ctx = {}  # populated in main(); lets the _ensure_* helpers see env/account

def _resolve_account(session, override):
    if override:
        return override
    load_project_env()
    account = os.environ.get("AWS_ACCOUNT_ID")
    if account:
        return account
    return session.client("sts").get_caller_identity()["Account"]


def _resolve_alert_email():
    load_project_env()
    return os.environ.get("SECURITY_ALERT_EMAIL") or os.environ.get("SES_SENDER") or ""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env", default="dev")
    parser.add_argument("--region", default=REGION)
    parser.add_argument("--account", default=None,
                        help="AWS account id (from .env AWS_ACCOUNT_ID or STS if omitted)")
    args = parser.parse_args()

    session = boto3.session.Session(region_name=args.region)
    account = _resolve_account(session, args.account)
    _env_ctx.update({"env": args.env, "account": account})
    names = resource_names(args.env, account, args.region)

    alert_raw = _resolve_alert_email()
    # Allow multiple recipients: "a@x.com, b@y.com" (or ";"). SNS subscribes each.
    emails = [e.strip() for e in alert_raw.replace(";", ",").split(",") if e.strip()]
    if not emails:
        print("[warn]   SECURITY_ALERT_EMAIL (and SES_SENDER) are unset — SNS alerts will have")
        print("         no recipient. Set SECURITY_ALERT_EMAIL in .env and re-run.")
    else:
        print(f"[using]  security alert recipients: {', '.join(emails)}")

    s3 = session.client("s3")
    ct = session.client("cloudtrail")
    sns = session.client("sns")
    events = session.client("events")
    logs = session.client("logs")
    cw = session.client("cloudwatch")

    print(f"\n== CloudTrail bucket + trail")
    _ensure_cloudtrail_bucket(s3, names["cloudtrail_bucket"], args.region)
    _ensure_trail(ct, names, args.region)

    print(f"\n== SNS alerts topic")
    topic_arn = _ensure_sns_topic(sns, names)
    _ensure_topic_policy(sns, topic_arn, names, args.region)
    print(f"[ok]      SNS topic {names['sns_topic']}")
    if emails:
        _ensure_email_subscription(sns, topic_arn, emails)

    print(f"\n== EventBridge alert rules")
    _ensure_alert_rule(events, names["rule_mapping_write"],
                       mapping_write_event_pattern(args.env, account, args.region), topic_arn)

    print(f"\n== CloudWatch alarm (H-2: GenerateMac via issue Lambda)")
    _ensure_issue_alarm(cw, names, topic_arn, args.env, account, args.region)

    print(f"\n== CloudWatch metric filters (authorizer + verify)")
    _ensure_metric_filters(logs, args.env)

    print(f"\n== CloudWatch security alarms (auth denial burst, IP, exceptions, verify errors)")
    _ensure_security_alarms(cw, args.env, account, args.region, topic_arn)

    print(f"\n== CloudWatch Logs retention ({LOG_RETENTION_DAYS} days)")
    _apply_log_retention(logs, names, args.env)

    state = {
        "env": args.env,
        "account_id": account,
        "region": args.region,
        "cloudtrail_bucket": names["cloudtrail_bucket"],
        "trail_name": names["trail_name"],
        "sns_topic_arn": topic_arn,
        "sns_topic_name": names["sns_topic"],
        "rules": [names["rule_mapping_write"]],
        "issue_alarm": names["issue_alarm"],
        "security_alarms": [a["AlarmName"] for a in security_alarms(args.env, account, args.region, topic_arn)],
        "metric_filters": [mf["filter_name"] for mf in metric_filters(args.env)],
        "subscription_email": ", ".join(emails),
        "log_retention_days": LOG_RETENTION_DAYS,
        "mapping_table_arn": names["mapping_table_arn"],
    }
    state_path = ROOT / f"logging-state-{args.env}.json"
    state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")
    print(f"\n[state]   wrote {state_path}")
    print(f"\nDone. Next: confirm the SNS email, then run audit_logging.py.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
