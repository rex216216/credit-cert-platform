"""
WAF provisioning for the credit-cert API Gateway..

Attaches an AWS WAFv2 Web ACL to the API Gateway stage with:
- AWS managed rules (common threats + known bad inputs)
- Rate limiting per IP (defense-in-depth before API key throttle)

Run after provision_network.py:
    python provision_waf.py --env dev --api-arn <api-gateway-stage-arn>
"""

import argparse
import sys
import time

import boto3
from botocore.exceptions import ClientError

REGION = "us-east-1"
ASSOCIATE_RETRY_DELAYS = (5, 10, 20, 30, 45)


def _get_acl_arn(wafv2, acl_name: str) -> str:
    acls = wafv2.list_web_acls(Scope="REGIONAL")["WebACLs"]
    return next(a["ARN"] for a in acls if a["Name"] == acl_name)


def _create_or_get_acl(wafv2, env: str) -> str:
    acl_name = f"credit-cert-waf-{env}"
    try:
        resp = wafv2.create_web_acl(
            Name=acl_name,
            Scope="REGIONAL",
            DefaultAction={"Allow": {}},
            Rules=[
                {
                    "Name": "AWSManagedRulesCommonRuleSet",
                    "Priority": 1,
                    "OverrideAction": {"None": {}},
                    "Statement": {
                        "ManagedRuleGroupStatement": {
                            "VendorName": "AWS",
                            "Name": "AWSManagedRulesCommonRuleSet",
                        }
                    },
                    "VisibilityConfig": {
                        "SampledRequestsEnabled": True,
                        "CloudWatchMetricsEnabled": True,
                        "MetricName": "CommonRuleSet",
                    },
                },
                {
                    "Name": "AWSManagedRulesKnownBadInputsRuleSet",
                    "Priority": 2,
                    "OverrideAction": {"None": {}},
                    "Statement": {
                        "ManagedRuleGroupStatement": {
                            "VendorName": "AWS",
                            "Name": "AWSManagedRulesKnownBadInputsRuleSet",
                        }
                    },
                    "VisibilityConfig": {
                        "SampledRequestsEnabled": True,
                        "CloudWatchMetricsEnabled": True,
                        "MetricName": "KnownBadInputs",
                    },
                },
                {
                    "Name": "RateLimitPerIP",
                    "Priority": 3,
                    "Action": {"Block": {}},
                    "Statement": {
                        "RateBasedStatement": {
                            "Limit": 300,
                            "AggregateKeyType": "IP",
                        }
                    },
                    "VisibilityConfig": {
                        "SampledRequestsEnabled": True,
                        "CloudWatchMetricsEnabled": True,
                        "MetricName": "RateLimitPerIP",
                    },
                },
            ],
            VisibilityConfig={
                "SampledRequestsEnabled": True,
                "CloudWatchMetricsEnabled": True,
                "MetricName": acl_name,
            },
        )
        acl_arn = resp["Summary"]["ARN"]
        print(f"[created] WAF Web ACL: {acl_name}")
        return acl_arn
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code in ("WAFDuplicateItemException", "WafLimitsExceededException"):
            acl_arn = _get_acl_arn(wafv2, acl_name)
            print(f"[exists]  WAF Web ACL: {acl_name}")
            return acl_arn
        raise


def _already_associated(wafv2, api_stage_arn: str, acl_arn: str) -> bool:
    try:
        resp = wafv2.get_web_acl_for_resource(ResourceArn=api_stage_arn)
        existing = resp.get("WebACL", {}).get("ARN")
        return existing == acl_arn
    except ClientError as e:
        if e.response["Error"]["Code"] == "WAFNonexistentItemException":
            return False
        raise


def _associate_with_retry(wafv2, acl_arn: str, api_stage_arn: str) -> None:
    if _already_associated(wafv2, api_stage_arn, acl_arn):
        print(f"          -> already associated with API Gateway stage")
        return

    last_error = None
    for attempt, delay in enumerate(ASSOCIATE_RETRY_DELAYS, start=1):
        try:
            wafv2.associate_web_acl(WebACLArn=acl_arn, ResourceArn=api_stage_arn)
            print(f"          -> associated with API Gateway stage")
            return
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code == "WAFDuplicateItemException":
                print(f"          -> already associated with API Gateway stage")
                return
            if code == "WAFUnavailableEntityException":
                last_error = e
                print(f"          -> stage not ready (attempt {attempt}/{len(ASSOCIATE_RETRY_DELAYS)}), retry in {delay}s...")
                time.sleep(delay)
                continue
            raise

    if last_error:
        raise last_error


def provision_waf(wafv2, api_stage_arn: str, env: str) -> str:
    acl_arn = _create_or_get_acl(wafv2, env)
    _associate_with_retry(wafv2, acl_arn, api_stage_arn)
    return acl_arn


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env", default="dev")
    parser.add_argument("--region", default=REGION)
    parser.add_argument("--api-arn", required=True,
                        help="ARN of the API Gateway stage to protect")
    args = parser.parse_args()

    session = boto3.session.Session(region_name=args.region)
    wafv2 = session.client("wafv2")
    provision_waf(wafv2, args.api_arn, args.env)
    print("\nDone. WAF attached to API Gateway.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
