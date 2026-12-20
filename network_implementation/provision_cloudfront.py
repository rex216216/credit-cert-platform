"""
CloudFront provisioning for the credit-cert static web app..

Creates a CloudFront distribution backed by an S3 bucket for the React/Vue
frontend. HTTPS-only; HTTP redirected to HTTPS.

Run after creating the S3 static site bucket:
    python provision_cloudfront.py --env dev --account <account-id>
"""

import argparse
import json
import sys
from pathlib import Path
import boto3
from botocore.exceptions import ClientError

REGION = "us-east-1"


def create_static_bucket(s3, bucket_name: str) -> str:
    try:
        s3.create_bucket(Bucket=bucket_name)
        print(f"[created] S3 static bucket: {bucket_name}")
    except ClientError as e:
        if e.response["Error"]["Code"] == "BucketAlreadyOwnedByYou":
            print(f"[exists]  S3 static bucket: {bucket_name}")
        else:
            raise

    s3.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
        },
    )
    return f"{bucket_name}.s3.amazonaws.com"


def provision_cloudfront(cf, s3_domain: str, bucket_name: str,
                         account: str, env: str) -> str:
    oac_name = f"credit-cert-oac-{env}"

    # Create Origin Access Control (OAC) so CloudFront can read private S3
    try:
        oac = cf.create_origin_access_control(
            OriginAccessControlConfig={
                "Name": oac_name,
                "OriginAccessControlOriginType": "s3",
                "SigningBehavior": "always",
                "SigningProtocol": "sigv4",
                "Description": f"OAC for credit-cert static site ({env})",
            }
        )
        oac_id = oac["OriginAccessControl"]["Id"]
        print(f"[created] OAC: {oac_name}")
    except ClientError as e:
        if "already exists" in str(e).lower():
            oacs = cf.list_origin_access_controls()["OriginAccessControlList"]["Items"]
            oac_id = next(o["Id"] for o in oacs if o["Name"] == oac_name)
            print(f"[exists]  OAC: {oac_name}")
        else:
            raise

    try:
        dist = cf.create_distribution(
            DistributionConfig={
                "CallerReference": f"credit-cert-{env}",
                "Comment": f"credit-cert web app ({env})",
                "DefaultRootObject": "index.html",
                "Origins": {
                    "Quantity": 1,
                    "Items": [{
                        "Id": "S3Origin",
                        "DomainName": s3_domain,
                        "OriginAccessControlId": oac_id,
                        "S3OriginConfig": {"OriginAccessIdentity": ""},
                    }],
                },
                "DefaultCacheBehavior": {
                    "TargetOriginId": "S3Origin",
                    "ViewerProtocolPolicy": "redirect-to-https",
                    "CachePolicyId": "658327ea-f89d-4fab-a63d-7e88639e58f6",  # CachingOptimized
                    "AllowedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"],
                                       "CachedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"]}},
                    "Compress": True,
                },
                # SPA fallback: serve index.html for 403/404 so React Router works
                "CustomErrorResponses": {
                    "Quantity": 2,
                    "Items": [
                        {"ErrorCode": 403, "ResponseCode": "200",
                         "ResponsePagePath": "/index.html", "ErrorCachingMinTTL": 0},
                        {"ErrorCode": 404, "ResponseCode": "200",
                         "ResponsePagePath": "/index.html", "ErrorCachingMinTTL": 0},
                    ],
                },
                "Enabled": True,
                "HttpVersion": "http2",
                "PriceClass": "PriceClass_100",  # US/EU only — cheapest for demo
            }
        )
        domain = dist["Distribution"]["DomainName"]
        dist_id = dist["Distribution"]["Id"]
        print(f"[created] CloudFront distribution: {dist_id}")
    except ClientError as e:
        if "already exists" in str(e).lower():
            dists = cf.list_distributions()["DistributionList"].get("Items", [])
            d = next((d for d in dists
                      if d["Comment"] == f"credit-cert web app ({env})"), None)
            domain = d["DomainName"] if d else "<check console>"
            dist_id = d["Id"] if d else "<check console>"
            print(f"[exists]  CloudFront distribution")
        else:
            raise

    # Grant CloudFront OAC read access to the S3 bucket
    s3 = boto3.client("s3")
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "AllowCloudFrontOAC",
            "Effect": "Allow",
            "Principal": {"Service": "cloudfront.amazonaws.com"},
            "Action": "s3:GetObject",
            "Resource": f"arn:aws:s3:::{bucket_name}/*",
            "Condition": {"StringEquals": {
                "AWS:SourceArn": f"arn:aws:cloudfront::{account}:distribution/{dist_id}"
            }},
        }],
    }
    s3.put_bucket_policy(Bucket=bucket_name, Policy=json.dumps(policy))
    print(f"          -> S3 bucket policy updated for OAC access")

    return domain


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env", default="dev")
    parser.add_argument("--account", required=True, help="AWS account ID")
    args = parser.parse_args()

    # Load project .env so static IAM keys are used (not aws-login SSO cache).
    ROOT = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(ROOT))
    from project_env import load_project_env  # noqa: E402
    load_project_env()

    session = boto3.session.Session(region_name=REGION)
    s3 = session.client("s3")
    cf = session.client("cloudfront")

    bucket_name = f"credit-cert-web-{args.env}-{args.account}"
    s3_domain = create_static_bucket(s3, bucket_name)
    domain = provision_cloudfront(cf, s3_domain, bucket_name, args.account, args.env)

    print(f"\nDone.")
    print(f"  CloudFront URL : https://{domain}")
    print(f"  S3 bucket      : {bucket_name}")
    print(f"\nDeploy frontend: aws s3 sync ./dist s3://{bucket_name}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
