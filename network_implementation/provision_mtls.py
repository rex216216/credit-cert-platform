"""
mTLS scaffolding for Bank Verify API (DESIGN.md §5.6).

Optional — requires custom domain + ACM certificate. Some sandbox
accounts block custom domains; use as a production deployment guide.

Usage:
    python provision_mtls.py --env dev --domain verify.example.com \
        --certificate-arn arn:aws:acm:us-east-1:ACCOUNT:certificate/ID \
        --api-id API_ID --stage dev
"""

import argparse
import sys

import boto3
from botocore.exceptions import ClientError

REGION = "us-east-1"


def provision_truststore(s3, env: str, account: str) -> str:
    bucket = f"credit-cert-truststore-{env}"
    try:
        s3.create_bucket(Bucket=bucket)
        print(f"[created] truststore bucket {bucket}")
    except ClientError as e:
        if e.response["Error"]["Code"] not in ("BucketAlreadyOwnedByYou", "BucketAlreadyExists"):
            raise
        print(f"[exists]  truststore bucket {bucket}")
    s3.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
        },
    )
    return f"arn:aws:s3:::{bucket}/truststore.pem"


def provision_custom_domain(apigw, domain: str, cert_arn: str, api_id: str,
                          stage: str, truststore_uri: str) -> str:
    try:
        apigw.create_domain_name(
            DomainName=domain,
            RegionalCertificateArn=cert_arn,
            EndpointConfiguration={"types": ["REGIONAL"]},
            MutualTlsAuthentication={"truststoreUri": truststore_uri},
        )
        print(f"[created] custom domain {domain}")
    except ClientError as e:
        if e.response["Error"]["Code"] != "ConflictException":
            raise
        print(f"[exists]  custom domain {domain}")

    apigw.create_base_path_mapping(
        DomainName=domain,
        RestApiId=api_id,
        Stage=stage,
    )
    return f"https://{domain}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env", default="dev")
    parser.add_argument("--region", default=REGION)
    parser.add_argument("--domain", required=True)
    parser.add_argument("--certificate-arn", required=True)
    parser.add_argument("--api-id", required=True)
    parser.add_argument("--stage", default="dev")
    args = parser.parse_args()

    session = boto3.session.Session(region_name=args.region)
    account = session.client("sts").get_caller_identity()["Account"]
    s3 = session.client("s3")
    apigw = session.client("apigateway")

    truststore_uri = provision_truststore(s3, args.env, account)
    url = provision_custom_domain(
        apigw, args.domain, args.certificate_arn,
        args.api_id, args.stage, truststore_uri,
    )
    print(f"\nDone. Bank verify URL: {url}/v1/verify")
    print("Upload bank client CA bundle to truststore bucket as truststore.pem")
    return 0


if __name__ == "__main__":
    sys.exit(main())
