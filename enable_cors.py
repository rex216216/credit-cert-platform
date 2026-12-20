"""
Enable CORS on all API Gateway resources under /v1.

Adds an OPTIONS method with MOCK integration that returns the CORS headers,
so the browser's preflight check passes for authenticated POST/PUT/DELETE
requests from the frontend (localhost).

    python enable_cors.py --api-id <API_ID> --stage dev
"""

import argparse
import sys
from pathlib import Path
import boto3
from botocore.exceptions import ClientError

REGION = "us-east-1"

CORS_HEADERS = {
    "method.response.header.Access-Control-Allow-Headers": "'Content-Type,X-Amz-Date,Authorization,X-Api-Key,X-Requested-With'",
    "method.response.header.Access-Control-Allow-Methods": "'GET,POST,PUT,DELETE,OPTIONS'",
    "method.response.header.Access-Control-Allow-Origin":  "'*'",
}


def enable_cors_on_resource(apigw, api_id: str, resource_id: str) -> bool:
    """Add OPTIONS + MOCK + CORS headers to one resource. Returns True if added."""
    # Skip if OPTIONS already exists
    try:
        apigw.get_method(restApiId=api_id, resourceId=resource_id,
                         httpMethod="OPTIONS")
        return False
    except ClientError:
        pass

    apigw.put_method(
        restApiId=api_id, resourceId=resource_id,
        httpMethod="OPTIONS", authorizationType="NONE",
    )
    apigw.put_integration(
        restApiId=api_id, resourceId=resource_id, httpMethod="OPTIONS",
        type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    apigw.put_method_response(
        restApiId=api_id, resourceId=resource_id, httpMethod="OPTIONS",
        statusCode="200",
        responseParameters={k: True for k in CORS_HEADERS},
    )
    apigw.put_integration_response(
        restApiId=api_id, resourceId=resource_id, httpMethod="OPTIONS",
        statusCode="200",
        responseParameters=CORS_HEADERS,
        responseTemplates={"application/json": ""},
    )
    return True


def enable_gateway_responses_cors(apigw, api_id: str) -> None:
    """Configure API Gateway's auth-related gateway responses to include CORS headers.

    Without this, when the Cognito authorizer rejects a request (401 Unauthorized)
    API Gateway returns the response without any CORS headers, and the browser
    blocks the JS from reading it ("Failed to fetch"). The Lambda never runs in
    this case, so its own CORS headers never get added.

    Configure every response type the Cognito authorizer / API Gateway might
    emit before the Lambda runs.
    """
    cors_params = {
        "gatewayresponse.header.Access-Control-Allow-Origin": "'*'",
        "gatewayresponse.header.Access-Control-Allow-Headers": "'Content-Type,X-Amz-Date,Authorization,X-Api-Key,X-Requested-With'",
        "gatewayresponse.header.Access-Control-Allow-Methods": "'GET,POST,PUT,DELETE,OPTIONS'",
    }
    # (response_type, default status code used by API Gateway for this type)
    responses = [
        ("DEFAULT_4XX", "403"),
        ("DEFAULT_5XX", "500"),
        ("UNAUTHORIZED", "401"),
        ("ACCESS_DENIED", "403"),
        ("MISSING_AUTHENTICATION_TOKEN", "403"),
        ("RESOURCE_NOT_FOUND", "404"),
        ("EXPIRED_TOKEN", "403"),
        ("THROTTLED", "429"),
        ("QUOTA_EXCEEDED", "429"),
    ]
    for response_type, status_code in responses:
        try:
            apigw.put_gateway_response(
                restApiId=api_id,
                responseType=response_type,
                statusCode=status_code,
                responseParameters=cors_params,
            )
        except ClientError as e:
            print(f"[skip]    {response_type}: {e.response['Error']['Code']}")
    print(f"[set]     {len(responses)} gateway responses include CORS headers")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api-id", required=True)
    parser.add_argument("--stage", default="dev")
    parser.add_argument("--region", default=REGION)
    args = parser.parse_args()

    # Load project .env so static IAM keys are used (not aws-login SSO cache).
    ROOT = Path(__file__).resolve().parent
    sys.path.insert(0, str(ROOT))
    from project_env import load_project_env  # noqa: E402
    load_project_env()

    apigw = boto3.client("apigateway", region_name=args.region)

    resources = apigw.get_resources(restApiId=args.api_id)["items"]
    added = 0
    for r in resources:
        # Only add to /v1/* resources (skip root and /v1 itself is fine too)
        path = r.get("path", "")
        if not path.startswith("/v1"):
            continue
        if enable_cors_on_resource(apigw, args.api_id, r["id"]):
            print(f"[added]   OPTIONS on {path}")
            added += 1
        else:
            print(f"[exists]  OPTIONS on {path}")

    # Configure default 4xx/5xx gateway responses to include CORS headers
    # (otherwise Cognito authorizer 401s block the browser from reading the response)
    enable_gateway_responses_cors(apigw, args.api_id)

    print(f"\nDeploying stage '{args.stage}'...")
    apigw.create_deployment(restApiId=args.api_id, stageName=args.stage)
    print(f"[deployed] {added} OPTIONS methods added, stage redeployed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
