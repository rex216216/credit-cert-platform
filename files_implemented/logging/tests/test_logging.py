"""Pure-function tests for the logging layer config builders (no AWS, no boto3).

Runs as part of the static suite (ci_pipeline.py --static-only). These pin the
load-bearing shapes: the CloudTrail bucket policy, the AdvancedEventSelectors,
the EventBridge patterns, metric filters, security alarms, and the SNS topic
policy + its idempotent merge.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config import (  # noqa: E402
    CT_PUBLISH_SID,
    CW_ALARM_PUBLISH_SID,
    EB_PUBLISH_SID,
    LOG_RETENTION_DAYS,
    METRIC_NAMESPACE,
    advanced_event_selectors,
    cloudtrail_bucket_policy,
    insight_selectors,
    issue_generatemac_alarm,
    mapping_write_event_pattern,
    merge_topic_policy,
    metric_filters,
    resource_names,
    s3_bucket_arns,
    security_alarms,
    sns_topic_policy,
)

ENV, ACCOUNT, REGION = "dev", "123456789012", "us-east-1"


# --- resource names -------------------------------------------------------

def test_resource_names_format():
    n = resource_names(ENV, ACCOUNT, REGION)
    assert n["cloudtrail_bucket"] == "credit-cert-cloudtrail-dev-123456789012"
    assert n["trail_name"] == "credit-cert-trail-dev"
    assert n["sns_topic"] == "credit-cert-security-alerts-dev"
    assert n["rule_mapping_write"] == "credit-cert-alert-mapping-write-dev"
    assert n["issue_function"] == "credit-cert-issue-dev"
    assert n["issue_alarm"] == "credit-cert-generatemac-alarm-dev"
    assert n["api_log_group"] == "/aws/apigateway/credit-cert-dev"
    assert n["lambda_log_prefix"] == "/aws/lambda/credit-cert-"
    assert n["mapping_table_arn"] == (
        "arn:aws:dynamodb:us-east-1:123456789012:table/credit-cert-mapping-dev"
    )
    assert n["authorizer_function"] == "credit-cert-bank-authorizer-dev"
    assert n["verify_function"] == "credit-cert-verify-dev"
    assert n["authorizer_log_group"] == "/aws/lambda/credit-cert-bank-authorizer-dev"
    assert n["verify_log_group"] == "/aws/lambda/credit-cert-verify-dev"


def test_log_retention_days_is_90():
    assert LOG_RETENTION_DAYS == 90


# --- CloudTrail bucket policy --------------------------------------------

def test_cloudtrail_bucket_policy_shape():
    pol = cloudtrail_bucket_policy(ENV, ACCOUNT, REGION)
    assert pol["Version"] == "2012-10-17"
    stmts = pol["Statement"]
    assert len(stmts) == 2
    sids = {s["Sid"] for s in stmts}
    assert {"AWSCloudTrailAclCheck20150319", "AWSCloudTrailWrite20150319"} == sids
    principals = [s["Principal"].get("Service") for s in stmts]
    assert all(p == "cloudtrail.amazonaws.com" for p in principals)
    actions = {s["Action"] for s in stmts}
    assert "s3:GetBucketAcl" in actions and "s3:PutObject" in actions
    write = next(s for s in stmts if s["Action"] == "s3:PutObject")
    assert write["Resource"].endswith(f"/AWSLogs/{ACCOUNT}/*")
    assert write["Condition"]["StringEquals"]["s3:x-amz-acl"] == "bucket-owner-full-control"


# --- Advanced event selectors --------------------------------------------

def _selectors_by_type(selectors, rtype):
    out = []
    for s in selectors:
        fields = {}
        for f in s["FieldSelectors"]:
            fields[f["Field"]] = f.get("Equals") or f.get("StartsWith")
        if fields.get("resources.type") == [rtype] and fields.get("eventCategory") == ["Data"]:
            out.append(fields)
    return out


def test_selectors_no_kms_data_events():
    """KMS data events are NOT supported on this account's legacy trail."""
    selectors = advanced_event_selectors(ENV, ACCOUNT, REGION)
    kms = _selectors_by_type(selectors, "AWS::KMS::Key")
    assert len(kms) == 0


def test_selectors_scope_dynamodb_to_all_project_tables():
    selectors = advanced_event_selectors(ENV, ACCOUNT, REGION)
    ddb_sel = None
    for s in selectors:
        fields = {}
        for f in s["FieldSelectors"]:
            fields[f["Field"]] = f.get("Equals") or f.get("StartsWith")
        if fields.get("resources.type") == ["AWS::DynamoDB::Table"]:
            ddb_sel = fields
            break
    assert ddb_sel is not None
    # Uses StartsWith to cover all credit-cert-* tables
    arn_prefix = ddb_sel["resources.ARN"]
    assert len(arn_prefix) == 1
    assert "credit-cert-" in arn_prefix[0]


def test_selectors_include_lambda_data_events():
    selectors = advanced_event_selectors(ENV, ACCOUNT, REGION)
    lambda_sel = None
    for s in selectors:
        fields = {}
        for f in s["FieldSelectors"]:
            fields[f["Field"]] = f.get("Equals") or f.get("StartsWith")
        if fields.get("resources.type") == ["AWS::Lambda::Function"]:
            lambda_sel = s
            break
    assert lambda_sel is not None
    arn_field = next(f for f in lambda_sel["FieldSelectors"] if f["Field"] == "resources.ARN")
    assert any("credit-cert-" in a for a in arn_field["StartsWith"])


def test_selectors_include_s3_object_data_events():
    selectors = advanced_event_selectors(ENV, ACCOUNT, REGION)
    s3_sels = []
    for s in selectors:
        fields = {f["Field"]: f.get("Equals") or f.get("StartsWith") for f in s["FieldSelectors"]}
        if fields.get("resources.type") == ["AWS::S3::Object"]:
            s3_sels.append(s)
    assert len(s3_sels) == 1
    # Should reference all 4 data bucket ARN prefixes
    starts_field = next(
        f for f in s3_sels[0]["FieldSelectors"] if f["Field"] == "resources.ARN"
    )
    arns = starts_field["StartsWith"]
    assert len(arns) == 4
    assert any("uploads" in a for a in arns)
    assert any("scoring" in a for a in arns)
    assert any("results" in a for a in arns)
    assert any("bank" in a for a in arns)


def test_selectors_include_management_events():
    selectors = advanced_event_selectors(ENV, ACCOUNT, REGION)
    mgmt = [s for s in selectors
            if {f["Field"]: f.get("Equals") or f.get("StartsWith") for f in s["FieldSelectors"]}.get("eventCategory") == ["Management"]]
    assert len(mgmt) == 1
    fields = {f["Field"] for f in mgmt[0]["FieldSelectors"]}
    assert "readOnly" not in fields


# --- S3 bucket ARNs ---------------------------------------------------------

def test_s3_bucket_arns_returns_4_prefixes():
    arns = s3_bucket_arns(ENV, ACCOUNT)
    assert len(arns) == 4
    for arn in arns:
        assert arn.startswith("arn:aws:s3:::")
        assert arn.endswith("/")


# --- Insight selectors -------------------------------------------------------

def test_insight_selectors_shape():
    sel = insight_selectors()
    assert len(sel) == 2
    types = {s["InsightType"] for s in sel}
    assert "ApiCallRateInsight" in types
    assert "ApiErrorRateInsight" in types


# --- EventBridge patterns -------------------------------------------------

def test_issue_generatemac_alarm_shape():
    topic_arn = f"arn:aws:sns:{REGION}:{ACCOUNT}:credit-cert-security-alerts-{ENV}"
    alarm = issue_generatemac_alarm(ENV, ACCOUNT, REGION, topic_arn)
    assert alarm["AlarmName"] == "credit-cert-generatemac-alarm-dev"
    assert alarm["Namespace"] == "AWS/Lambda"
    assert alarm["MetricName"] == "Invocations"
    assert alarm["Dimensions"] == [{"Name": "FunctionName", "Value": "credit-cert-issue-dev"}]
    assert alarm["ComparisonOperator"] == "GreaterThanThreshold"
    assert alarm["Threshold"] == 0
    assert alarm["AlarmActions"] == [topic_arn]


def test_mapping_write_event_pattern():
    p = mapping_write_event_pattern(ENV, ACCOUNT, REGION)
    assert p["source"] == ["aws.dynamodb"]
    assert p["detail"]["eventName"] == ["PutItem", "UpdateItem", "DeleteItem"]
    mapping_arn = resource_names(ENV, ACCOUNT, REGION)["mapping_table_arn"]
    assert p["detail"]["resources"] == [mapping_arn]


# --- SNS topic policy -----------------------------------------------------

def test_sns_topic_policy_allows_eventbridge_and_cloudwatch():
    pol = sns_topic_policy(ENV, ACCOUNT, REGION)
    assert len(pol["Statement"]) == 3

    eb_stmt = next(s for s in pol["Statement"] if s.get("Sid") == EB_PUBLISH_SID)
    assert eb_stmt["Principal"]["Service"] == "events.amazonaws.com"
    assert eb_stmt["Action"] == "sns:Publish"
    assert eb_stmt["Resource"].endswith("credit-cert-security-alerts-dev")
    source_arns = eb_stmt["Condition"]["ArnLike"]["aws:SourceArn"]
    assert any("credit-cert-alert-mapping-write-dev" in a for a in source_arns)

    cw_stmt = next(s for s in pol["Statement"] if s.get("Sid") == CW_ALARM_PUBLISH_SID)
    assert cw_stmt["Principal"]["Service"] == "cloudwatch.amazonaws.com"
    assert cw_stmt["Action"] == "sns:Publish"
    source_arns_cw = cw_stmt["Condition"]["ArnLike"]["aws:SourceArn"]
    assert any("credit-cert-generatemac-alarm-dev" in a for a in source_arns_cw)

    ct_stmt = next(s for s in pol["Statement"] if s.get("Sid") == CT_PUBLISH_SID)
    assert ct_stmt["Principal"]["Service"] == "cloudtrail.amazonaws.com"
    assert ct_stmt["Action"] == "sns:Publish"
    source_arns_ct = ct_stmt["Condition"]["ArnLike"]["aws:SourceArn"]
    assert any("credit-cert-trail-dev" in a for a in source_arns_ct)


def test_merge_topic_policy_is_idempotent():
    once = merge_topic_policy(None, ENV, ACCOUNT, REGION)
    twice = merge_topic_policy(once, ENV, ACCOUNT, REGION)
    eb_once = [s for s in once["Statement"] if s.get("Sid") == EB_PUBLISH_SID]
    eb_twice = [s for s in twice["Statement"] if s.get("Sid") == EB_PUBLISH_SID]
    cw_once = [s for s in once["Statement"] if s.get("Sid") == CW_ALARM_PUBLISH_SID]
    cw_twice = [s for s in twice["Statement"] if s.get("Sid") == CW_ALARM_PUBLISH_SID]
    ct_once = [s for s in once["Statement"] if s.get("Sid") == CT_PUBLISH_SID]
    ct_twice = [s for s in twice["Statement"] if s.get("Sid") == CT_PUBLISH_SID]
    assert len(eb_once) == 1
    assert len(eb_twice) == 1
    assert len(cw_once) == 1
    assert len(cw_twice) == 1
    assert len(ct_once) == 1
    assert len(ct_twice) == 1
    assert json.dumps(once, sort_keys=True) == json.dumps(twice, sort_keys=True)


def test_merge_topic_policy_preserves_existing_statements():
    existing = {"Version": "2012-10-17", "Statement": [{"Sid": "Other", "Effect": "Allow"}]}
    merged = merge_topic_policy(existing, ENV, ACCOUNT, REGION)
    sids = {s.get("Sid") for s in merged["Statement"]}
    assert "Other" in sids and EB_PUBLISH_SID in sids and CW_ALARM_PUBLISH_SID in sids


# --- Metric filters ----------------------------------------------------------

def test_metric_filters_returns_5_entries():
    filters = metric_filters(ENV)
    assert len(filters) == 5
    names = [mf["filter_name"] for mf in filters]
    assert any("auth-unknown-key" in n for n in names)
    assert any("auth-ip-denied" in n for n in names)
    assert any("auth-cert-mismatch" in n for n in names)
    assert any("auth-exception" in n for n in names)
    assert any("verify-error" in n for n in names)


def test_metric_filters_target_correct_log_groups():
    filters = metric_filters(ENV)
    auth_filters = [f for f in filters if "auth" in f["filter_name"]]
    verify_filters = [f for f in filters if "verify" in f["filter_name"]]
    for f in auth_filters:
        assert f["log_group"] == "/aws/lambda/credit-cert-bank-authorizer-dev"
    for f in verify_filters:
        assert f["log_group"] == "/aws/lambda/credit-cert-verify-dev"


# --- Security alarms ---------------------------------------------------------

def test_security_alarms_returns_4_alarms():
    topic_arn = f"arn:aws:sns:{REGION}:{ACCOUNT}:credit-cert-security-alerts-{ENV}"
    alarms = security_alarms(ENV, ACCOUNT, REGION, topic_arn)
    assert len(alarms) == 4
    for a in alarms:
        assert a["Namespace"] == METRIC_NAMESPACE
        assert a["AlarmActions"] == [topic_arn]
        assert a["TreatMissingData"] == "notBreaching"


def test_security_alarms_names():
    topic_arn = f"arn:aws:sns:{REGION}:{ACCOUNT}:credit-cert-security-alerts-{ENV}"
    alarms = security_alarms(ENV, ACCOUNT, REGION, topic_arn)
    names = [a["AlarmName"] for a in alarms]
    assert f"credit-cert-auth-denial-burst-{ENV}" in names
    assert f"credit-cert-auth-ip-denied-{ENV}" in names
    assert f"credit-cert-auth-exception-{ENV}" in names
    assert f"credit-cert-verify-error-{ENV}" in names
