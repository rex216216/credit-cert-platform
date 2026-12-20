"""
Lambda: Apply handler — transitions application DRAFT → EMPLOYEE_REVIEW.

Triggered by User submitting an application (POST /v1/apply).
Also supports Step Functions reopen action (NEEDS_REVISION → DRAFT).

Guards: application must be in DRAFT state; User must own it.
On success: updates DynamoDB status to EMPLOYEE_REVIEW, invokes Notify Lambda
to send confirm email (S1 in flowchart).

Note: DESIGN.md §3 has DRAFT→LOCKED→EMPLOYEE_REVIEW as two steps with the
LOCKED→EMPLOYEE_REVIEW transition automated by Step Functions. Step Functions
is not deployed in the demo, so this handler collapses them into one transition.
"""

import json
import os
import boto3
from datetime import datetime, timezone

from auth_utils import parse_groups, require_company_id

dynamodb = boto3.resource("dynamodb")
s3 = boto3.client("s3")
lambda_client = boto3.client("lambda")

TABLE = os.environ["APPLICATIONS_TABLE"]
UPLOADS_BUCKET = os.environ["UPLOADS_BUCKET"]
NOTIFY_FUNCTION = os.environ["NOTIFY_FUNCTION"]


def _groups(claims):
    return parse_groups(claims)


def _is_api_gateway(event) -> bool:
    return bool(event.get("requestContext", {}).get("authorizer"))


def handler(event, context):
    # Step Functions / direct invoke (reopen after NEEDS_REVISION)
    if not _is_api_gateway(event):
        if event.get("action") == "reopen":
            application_id = event.get("application_id")
            table = dynamodb.Table(TABLE)
            try:
                table.update_item(
                    Key={"application_id": application_id},
                    UpdateExpression="SET #s = :draft, updated_at = :now",
                    ConditionExpression="#s = :revision",
                    ExpressionAttributeNames={"#s": "status"},
                    ExpressionAttributeValues={
                        ":draft": "DRAFT",
                        ":revision": "NEEDS_REVISION",
                        ":now": datetime.now(timezone.utc).isoformat(),
                    },
                )
                return {"status": "DRAFT", "application_id": application_id}
            except dynamodb.meta.client.exceptions.ConditionalCheckFailedException:
                return {"status": "error", "error": "Application not in NEEDS_REVISION state"}
        return {"status": "error", "error": "Unsupported direct invoke action"}

    claims = event["requestContext"]["authorizer"]["claims"]
    if not (set(_groups(claims)) & {"SME"}):
        return _resp(403, {"error": "Only SME users may submit applications"})
    company_id = require_company_id(claims)
    if not company_id:
        return _resp(400, {"error": "custom:company_id required on SME user"})

    body = json.loads(event.get("body") or "{}")
    application_id = body.get("application_id")

    if not application_id:
        return _resp(400, {"error": "application_id required"})

    table = dynamodb.Table(TABLE)

    item = table.get_item(Key={"application_id": application_id}).get("Item")
    if not item:
        return _resp(404, {"error": "Application not found"})
    if item.get("company_id") != company_id:
        return _resp(403, {"error": "Forbidden"})
    if item.get("status") != "DRAFT":
        return _resp(409, {"error": "Application not in DRAFT state or not owned by you"})

    prefix = f"{company_id}/{application_id}/"
    uploads = s3.list_objects_v2(Bucket=UPLOADS_BUCKET, Prefix=prefix, MaxKeys=1)
    if not uploads.get("Contents"):
        return _resp(409, {"error": "Upload at least one PDF before submitting"})

    try:
        table.update_item(
            Key={"application_id": application_id},
            UpdateExpression="SET #s = :review, updated_at = :now",
            ConditionExpression="#s = :draft AND company_id = :cid",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={
                ":review": "EMPLOYEE_REVIEW",
                ":draft": "DRAFT",
                ":cid": company_id,
                ":now": datetime.now(timezone.utc).isoformat(),
            },
        )
    except dynamodb.meta.client.exceptions.ConditionalCheckFailedException:
        return _resp(409, {"error": "Application state changed — refresh and try again"})

    lambda_client.invoke(
        FunctionName=NOTIFY_FUNCTION,
        InvocationType="Event",
        Payload=json.dumps({
            "type": "CONFIRM",
            "company_id": company_id,
            "application_id": application_id,
        }),
    )

    return _resp(200, {"status": "EMPLOYEE_REVIEW", "application_id": application_id})


def _resp(status, body):
    return {
        "statusCode": status,
        "headers": {
            "Content-Type": "application/json",
            "Access-Control-Allow-Origin": "*",
        },
        "body": json.dumps(body),
    }
