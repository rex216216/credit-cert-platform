"""Resource naming and policy/selector builders for the logging/monitoring layer
(closes audit findings LOG-01/H-2, LOG-05, LOG-06).

Mirrors the shape of network_implementation/config.py: names + constants in one
place, and *pure builder functions* for the CloudTrail bucket policy, the trail's
AdvancedEventSelectors, the EventBridge rule patterns, and the SNS topic policy.
Keeping these as pure functions means they can be unit-tested without AWS (see
tests/test_logging.py) and reused identically by provision_logging.py and
audit_logging.py.

See DESIGN.md §4.5 (alert on every GenerateMac), §8 (CloudTrail/CloudWatch row).
"""

from __future__ import annotations

REGION = "us-east-1"

# DESIGN §8 / audit LOG-06. Balances CloudWatch cost against a realistic
# investigation window for certificate-forgery / mapping-tampering incidents,
# which may be discovered weeks after the fact. 90 days covers a full quarter.
LOG_RETENTION_DAYS = 90

# SNS topic-policy Sids (so re-runs merge idempotently by Sid).
EB_PUBLISH_SID = "AllowEventBridgePublish"        # events.amazonaws.com -> mapping-write rule
CW_ALARM_PUBLISH_SID = "AllowCloudWatchAlarmPublish"  # cloudwatch.amazonaws.com -> issue alarm
CT_PUBLISH_SID = "AllowCloudTrailPublish"         # cloudtrail.amazonaws.com -> log delivery

# Metric filter / alarm namespace for security signals.
METRIC_NAMESPACE = "credit-cert"

# Account/region are passed in (not imported) so the builders stay pure and
# testable; provision_logging.py / audit_logging.py resolve the real values.
def resource_names(env: str, account: str, region: str = REGION) -> dict:
    """All logging-layer resource names for one environment."""
    return {
        "cloudtrail_bucket":   f"credit-cert-cloudtrail-{env}-{account}",
        "trail_name":          f"credit-cert-trail-{env}",
        "sns_topic":           f"credit-cert-security-alerts-{env}",
        "rule_mapping_write":  f"credit-cert-alert-mapping-write-{env}",
        # H-2 detective control: credit-cert-issue-{env} is the SOLE kms:GenerateMac
        # caller (separation of duties). KMS data events are not loggable on this
        # account's legacy CloudTrail trail (the API rejects resources.type =
        # AWS::KMS::Key; that would require a CloudTrail Lake/Event Data Store).
        # Alerting on the Lambda's Invocations metric is the implemented equivalent.
        "issue_function":      f"credit-cert-issue-{env}",
        "issue_alarm":         f"credit-cert-generatemac-alarm-{env}",
        # Matches network_implementation/config.py (API GW access-log group).
        "api_log_group":       f"/aws/apigateway/credit-cert-{env}",
        # All credit-cert Lambdas are named credit-cert-{suffix}-{env}, so their
        # CloudWatch groups live under this prefix and end with the env suffix.
        "lambda_log_prefix":   "/aws/lambda/credit-cert-",
        "mapping_table_arn":   f"arn:aws:dynamodb:{region}:{account}:table/credit-cert-mapping-{env}",
        # Authorizer + verify Lambda names (metric filters target their log groups).
        "authorizer_function": f"credit-cert-bank-authorizer-{env}",
        "verify_function":     f"credit-cert-verify-{env}",
        "authorizer_log_group": f"/aws/lambda/credit-cert-bank-authorizer-{env}",
        "verify_log_group":    f"/aws/lambda/credit-cert-verify-{env}",
    }


def _rule_arn(name: str, env: str, account: str, region: str) -> str:
    return f"arn:aws:events:{region}:{account}:rule/{name}"


def _sns_arn(env: str, account: str, region: str) -> str:
    return f"arn:aws:sns:{region}:{account}:credit-cert-security-alerts-{env}"


def _alarm_arn(env: str, account: str, region: str) -> str:
    return f"arn:aws:cloudwatch:{region}:{account}:alarm:credit-cert-generatemac-alarm-{env}"


def _trail_arn(env: str, account: str, region: str) -> str:
    return f"arn:aws:cloudtrail:{region}:{account}:trail/credit-cert-trail-{env}"


# ---------------------------------------------------------------------------
# S3 bucket ARNs for object-level data events
# ---------------------------------------------------------------------------

S3_DATA_KINDS = ("uploads", "scoring", "results", "bank")


def s3_bucket_arns(env: str, account: str) -> list[str]:
    """ARN prefixes for the 4 data buckets (used by AdvancedEventSelectors StartsWith)."""
    return [f"arn:aws:s3:::credit-cert-{kind}-{env}-{account}/" for kind in S3_DATA_KINDS]


# ---------------------------------------------------------------------------
# CloudTrail S3 bucket policy
# ---------------------------------------------------------------------------

def cloudtrail_bucket_policy(env: str, account: str, region: str = REGION) -> dict:
    """The bucket policy CloudTrail requires to write log objects.

    Two statements: an AclCheck (GetBucketAcl) and the PutObject grant with the
    mandatory `s3:x-amz-acl = bucket-owner-full-control` condition. This is the
    AWS-documented shape; without it CloudTrail returns AccessDenied.
    """
    names = resource_names(env, account, region)
    bucket = names["cloudtrail_bucket"]
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AWSCloudTrailAclCheck20150319",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:GetBucketAcl",
                "Resource": f"arn:aws:s3:::{bucket}",
            },
            {
                "Sid": "AWSCloudTrailWrite20150319",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:PutObject",
                "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{account}/*",
                "Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control"}},
            },
        ],
    }


# ---------------------------------------------------------------------------
# CloudTrail AdvancedEventSelectors  (the load-bearing part for H-2 + LOG-05)
# ---------------------------------------------------------------------------

def advanced_event_selectors(env: str, account: str, region: str = REGION) -> list:
    """Trail event selectors.

    Four blocks:
      1. Management events (read + write) — readOnly omitted.
      2. DynamoDB DATA events scoped to all 3 project tables.
      3. S3 object-level DATA events scoped to the 4 cert data buckets.
      4. Lambda DATA events scoped to all credit-cert-* functions.
    """
    # All 3 DynamoDB tables
    ddb_tables = [
        f"arn:aws:dynamodb:{region}:{account}:table/credit-cert-mapping-{env}",
        f"arn:aws:dynamodb:{region}:{account}:table/credit-cert-applications-{env}",
        f"arn:aws:dynamodb:{region}:{account}:table/credit-cert-banks-{env}",
    ]
    bucket_arns = s3_bucket_arns(env, account)
    lambda_prefix = f"arn:aws:lambda:{region}:{account}:function:credit-cert-"
    return [
        {
            "Name": "Management events (read + write)",
            "FieldSelectors": [
                {"Field": "eventCategory", "Equals": ["Management"]},
            ],
        },
        {
            "Name": "DynamoDB data events (all project tables)",
            "FieldSelectors": [
                {"Field": "eventCategory", "Equals": ["Data"]},
                {"Field": "resources.type", "Equals": ["AWS::DynamoDB::Table"]},
                {"Field": "resources.ARN", "StartsWith": [
                    f"arn:aws:dynamodb:{region}:{account}:table/credit-cert-",
                ]},
            ],
        },
        {
            "Name": "S3 data events (certificate buckets)",
            "FieldSelectors": [
                {"Field": "eventCategory", "Equals": ["Data"]},
                {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
                {"Field": "resources.ARN", "StartsWith": bucket_arns},
            ],
        },
        {
            "Name": "Lambda data events (all credit-cert functions)",
            "FieldSelectors": [
                {"Field": "eventCategory", "Equals": ["Data"]},
                {"Field": "resources.type", "Equals": ["AWS::Lambda::Function"]},
                {"Field": "resources.ARN", "StartsWith": [lambda_prefix]},
            ],
        },
    ]


# ---------------------------------------------------------------------------
# CloudTrail Insights — automated anomaly detection
# ---------------------------------------------------------------------------

def insight_selectors() -> list:
    """InsightSelectors for put_insight_selectors: unusual call rates + error rates."""
    return [
        {"InsightType": "ApiCallRateInsight"},
        {"InsightType": "ApiErrorRateInsight"},
    ]


# ---------------------------------------------------------------------------
# CloudWatch alarm — H-2 (GenerateMac) via the sole-issuer Lambda
# ---------------------------------------------------------------------------

def issue_generatemac_alarm(env: str, account: str, region: str, topic_arn: str) -> dict:
    """CloudWatch alarm on credit-cert-issue-{env} Invocations -> SNS.

    credit-cert-issue-{env} is the ONLY Lambda that holds kms:GenerateMac, so any
    issuance (every successful GenerateMac) shows up here. Literal KMS CloudTrail
    data events are unavailable on this account's legacy trail (see
    advanced_event_selectors), so this Lambda-invocation alarm is the implemented
    H-2 detective control.

    Returns kwargs for CloudWatch `put_metric_alarm`: Sum(Invocations) > 0 in any
    60s window => ALARM => SNS.
    """
    names = resource_names(env, account, region)
    return {
        "AlarmName": names["issue_alarm"],
        "AlarmDescription": (
            f"Fires when {names['issue_function']} is invoked — the sole "
            "kms:GenerateMac caller (audit H-2). KMS CloudTrail data events are "
            "not supported on this legacy trail, so this Lambda-invocation alarm "
            "is the implemented equivalent."
        ),
        "Namespace": "AWS/Lambda",
        "MetricName": "Invocations",
        "Dimensions": [{"Name": "FunctionName", "Value": names["issue_function"]}],
        "Statistic": "Sum",
        "Period": 60,
        "EvaluationPeriods": 1,
        "Threshold": 0,
        "ComparisonOperator": "GreaterThanThreshold",
        "TreatMissingData": "notBreaching",
        "AlarmActions": [topic_arn],
    }


# ---------------------------------------------------------------------------
# EventBridge rule event patterns
# ---------------------------------------------------------------------------


def mapping_write_event_pattern(env: str, account: str, region: str = REGION) -> dict:
    """Match CloudTrail DynamoDB PutItem/UpdateItem/DeleteItem on the mapping
    table. Fires the LOG-05 alert via SNS."""
    mapping_arn = resource_names(env, account, region)["mapping_table_arn"]
    return {
        "source": ["aws.dynamodb"],
        "detail-type": ["AWS API Call via CloudTrail"],
        "detail": {
            "eventSource": ["dynamodb.amazonaws.com"],
            "eventName": ["PutItem", "UpdateItem", "DeleteItem"],
            "resources": [mapping_arn],
        },
    }


# ---------------------------------------------------------------------------
# CloudWatch metric filters — security signals from authorizer + verify
# ---------------------------------------------------------------------------

def metric_filters(env: str) -> list[dict]:
    """Metric filter definitions for put_metric_filter.

    Each dict has keys: log_group, filter_name, filter_pattern,
    metric_name, metric_value.
    """
    names = resource_names(env, "000000000000")  # account irrelevant for log group names
    auth_lg = names["authorizer_log_group"]
    verify_lg = names["verify_log_group"]
    return [
        {
            "log_group": auth_lg,
            "filter_name": f"credit-cert-auth-unknown-key-{env}",
            "filter_pattern": '"lookup result: False"',
            "metric_name": "AuthUnknownKey",
            "metric_value": "1",
        },
        {
            "log_group": auth_lg,
            "filter_name": f"credit-cert-auth-ip-denied-{env}",
            "filter_pattern": '"ip_ok=False"',
            "metric_name": "AuthIPDenied",
            "metric_value": "1",
        },
        {
            "log_group": auth_lg,
            "filter_name": f"credit-cert-auth-cert-mismatch-{env}",
            "filter_pattern": '"cert_ok=False"',
            "metric_name": "AuthCertMismatch",
            "metric_value": "1",
        },
        {
            "log_group": auth_lg,
            "filter_name": f"credit-cert-auth-exception-{env}",
            "filter_pattern": '"[authorizer] EXCEPTION"',
            "metric_name": "AuthException",
            "metric_value": "1",
        },
        {
            "log_group": verify_lg,
            "filter_name": f"credit-cert-verify-error-{env}",
            "filter_pattern": '"Traceback (most recent call last)"',
            "metric_name": "VerifyError",
            "metric_value": "1",
        },
    ]


# ---------------------------------------------------------------------------
# CloudWatch security alarms — fires on repeated auth failures / errors
# ---------------------------------------------------------------------------

def security_alarms(env: str, account: str, region: str, topic_arn: str) -> list[dict]:
    """put_metric_alarm kwargs for security-signal alarms -> SNS."""
    return [
        {
            "AlarmName": f"credit-cert-auth-denial-burst-{env}",
            "AlarmDescription": (
                "Fires when total authorizer denials (unknown key + IP denied + "
                "cert mismatch) exceed 5 in 60s — possible brute-force or probing."
            ),
            "Namespace": METRIC_NAMESPACE,
            "MetricName": "AuthUnknownKey",
            "Statistic": "Sum",
            "Period": 60,
            "EvaluationPeriods": 1,
            "Threshold": 5,
            "ComparisonOperator": "GreaterThanThreshold",
            "TreatMissingData": "notBreaching",
            "AlarmActions": [topic_arn],
        },
        {
            "AlarmName": f"credit-cert-auth-ip-denied-{env}",
            "AlarmDescription": (
                "Fires when a bank request is denied due to IP not in allowlist."
            ),
            "Namespace": METRIC_NAMESPACE,
            "MetricName": "AuthIPDenied",
            "Statistic": "Sum",
            "Period": 60,
            "EvaluationPeriods": 1,
            "Threshold": 0,
            "ComparisonOperator": "GreaterThanThreshold",
            "TreatMissingData": "notBreaching",
            "AlarmActions": [topic_arn],
        },
        {
            "AlarmName": f"credit-cert-auth-exception-{env}",
            "AlarmDescription": (
                "Fires on any authorizer exception (fail-closed, but indicates a bug)."
            ),
            "Namespace": METRIC_NAMESPACE,
            "MetricName": "AuthException",
            "Statistic": "Sum",
            "Period": 60,
            "EvaluationPeriods": 1,
            "Threshold": 0,
            "ComparisonOperator": "GreaterThanThreshold",
            "TreatMissingData": "notBreaching",
            "AlarmActions": [topic_arn],
        },
        {
            "AlarmName": f"credit-cert-verify-error-{env}",
            "AlarmDescription": (
                "Fires on verify handler tracebacks (KMS/network/crypto failures)."
            ),
            "Namespace": METRIC_NAMESPACE,
            "MetricName": "VerifyError",
            "Statistic": "Sum",
            "Period": 60,
            "EvaluationPeriods": 1,
            "Threshold": 0,
            "ComparisonOperator": "GreaterThanThreshold",
            "TreatMissingData": "notBreaching",
            "AlarmActions": [topic_arn],
        },
    ]


# ---------------------------------------------------------------------------
# SNS topic policy (lets EventBridge publish to the alert topic)
# ---------------------------------------------------------------------------

def sns_topic_policy(env: str, account: str, region: str = REGION) -> dict:
    """Allow EventBridge, CloudWatch, and CloudTrail to publish to the alert topic.

    Three statements, each scoped by aws:SourceArn (defence in depth).
    """
    names = resource_names(env, account, region)
    topic = _sns_arn(env, account, region)
    return {
        "Version": "2012-10-17",
        "Id": "__default_policy_ID",
        "Statement": [
            {
                "Sid": EB_PUBLISH_SID,
                "Effect": "Allow",
                "Principal": {"Service": "events.amazonaws.com"},
                "Action": "sns:Publish",
                "Resource": topic,
                "Condition": {"ArnLike": {"aws:SourceArn": [
                    _rule_arn(names["rule_mapping_write"], env, account, region),
                ]}},
            },
            {
                "Sid": CW_ALARM_PUBLISH_SID,
                "Effect": "Allow",
                "Principal": {"Service": "cloudwatch.amazonaws.com"},
                "Action": "sns:Publish",
                "Resource": topic,
                "Condition": {"ArnLike": {"aws:SourceArn": [
                    _alarm_arn(env, account, region),
                ]}},
            },
            {
                "Sid": CT_PUBLISH_SID,
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "sns:Publish",
                "Resource": topic,
                "Condition": {"ArnLike": {"aws:SourceArn": [
                    _trail_arn(env, account, region),
                ]}},
            },
        ],
    }


def merge_topic_policy(existing: dict | None, env: str, account: str, region: str = REGION) -> dict:
    """Merge the EventBridge + CloudWatch statements into an existing topic policy.

    Idempotent: calling it twice yields the same two statements, not duplicates.
    If `existing` has no usable Statement list, a fresh policy is built.
    """
    policy = dict(existing) if isinstance(existing, dict) else {}
    statements = list(policy.get("Statement") or [])
    targets = sns_topic_policy(env, account, region)["Statement"]

    for target in targets:
        sid = target["Sid"]
        replaced = False
        for i, stmt in enumerate(statements):
            if isinstance(stmt, dict) and stmt.get("Sid") == sid:
                statements[i] = target
                replaced = True
                break
        if not replaced:
            statements.append(target)

    policy["Version"] = policy.get("Version", "2012-10-17")
    policy["Statement"] = statements
    return policy
