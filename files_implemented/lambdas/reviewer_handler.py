"""
Lambda: Reviewer decision handler — transitions REVIEWER_REVIEW to
APPROVED, NEEDS_REVISION, or REJECTED (DESIGN.md §3).

Triggered by Reviewer submitting a decision (POST /v1/reviewer/decide).
Guards: application must be in REVIEWER_REVIEW state.

- APPROVED     → reads scoring record; if employee recommended REJECT (no
                 credibility_level), reviewer MUST provide `credibility_level`
                 as override. Override is written back to the scoring record
                 so issue_handler reads a single source of truth. Then invokes
                 Result Lambda (async) + Purge Lambda (async).
- NEEDS_REVISION → re-opens User upload access (status → DRAFT), invokes Notify Lambda
- REJECTED     → invokes Purge Lambda (async), invokes Notify Lambda
"""

import json
import os
import boto3
from datetime import datetime, timezone
from botocore.exceptions import ClientError

from auth_utils import parse_groups

dynamodb = boto3.resource("dynamodb")
s3 = boto3.client("s3")
lambda_client = boto3.client("lambda")

TABLE = os.environ["APPLICATIONS_TABLE"]
SCORING_BUCKET = os.environ["SCORING_BUCKET"]
RESULT_FUNCTION = os.environ["RESULT_FUNCTION"]
PURGE_FUNCTION = os.environ["PURGE_FUNCTION"]
NOTIFY_FUNCTION = os.environ["NOTIFY_FUNCTION"]

VALID_DECISIONS = {"APPROVED", "NEEDS_REVISION", "REJECTED"}
VALID_LEVELS = {"AAA", "AA", "A", "BBB", "BB", "B", "CCC"}


def _invoke_async(function_name: str, payload: dict) -> None:
    resp = lambda_client.invoke(
        FunctionName=function_name,
        InvocationType="Event",
        Payload=json.dumps(payload),
    )
    if resp.get("StatusCode") != 202:
        raise RuntimeError(
            f"Async invoke of {function_name} failed with status {resp.get('StatusCode')}"
        )


def _groups(claims):
    return parse_groups(claims)


def handler(event, context):
    claims = event["requestContext"]["authorizer"]["claims"]
    if "Reviewer" not in _groups(claims):
        return _res(403, {"error": "Only Reviewer may make decisions"})
    reviewer_id = claims["sub"]
    body = json.loads(event.get("body") or "{}")
    application_id = body.get("application_id")
    decision = body.get("decision", "").upper()
    notes = body.get("notes", "")
    credibility_level_override = body.get("credibility_level")

    if not application_id or decision not in VALID_DECISIONS:
        return _res(400, {"error": f"application_id and decision ({', '.join(sorted(VALID_DECISIONS))}) required"})

    table = dynamodb.Table(TABLE)
    item = table.get_item(Key={"application_id": application_id}).get("Item")
    if not item:
        return _res(404, {"error": "Application not found"})
    if item.get("status") != "REVIEWER_REVIEW":
        return _res(409, {"error": "Application not in REVIEWER_REVIEW state"})

    company_id = item["company_id"]

    # On APPROVED: validate scoring record + handle reviewer override for REJECT recommendations
    if decision == "APPROVED":
        scoring_key = f"{company_id}/{application_id}/scoring.json"
        try:
            obj = s3.get_object(Bucket=SCORING_BUCKET, Key=scoring_key)
            scoring = json.loads(obj["Body"].read())
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code in ("404", "NoSuchKey", "NotFound"):
                return _res(409, {"error": "Cannot approve — employee scoring record missing"})
            raise

        if not scoring.get("credibility_level"):
            # Employee recommended REJECT (or otherwise omitted level).
            # Reviewer must override with a level to approve.
            if not credibility_level_override or credibility_level_override not in VALID_LEVELS:
                return _res(400, {
                    "error": "Employee recommended REJECT — reviewer must set credibility_level to approve"
                })
            scoring["credibility_level"] = credibility_level_override
            scoring["reviewer_override_by"] = reviewer_id
            s3.put_object(
                Bucket=SCORING_BUCKET,
                Key=scoring_key,
                Body=json.dumps(scoring),
                ContentType="application/json",
            )

    new_status = "DRAFT" if decision == "NEEDS_REVISION" else decision

    try:
        table.update_item(
            Key={"application_id": application_id},
            UpdateExpression="SET #s = :new_s, reviewer_id = :rid, reviewer_notes = :notes, updated_at = :now",
            ConditionExpression="#s = :expected",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={
                ":new_s": new_status,
                ":expected": "REVIEWER_REVIEW",
                ":rid": reviewer_id,
                ":notes": notes,
                ":now": datetime.now(timezone.utc).isoformat(),
            },
        )
    except dynamodb.meta.client.exceptions.ConditionalCheckFailedException:
        return _res(409, {"error": "Application not in REVIEWER_REVIEW state"})

    payload = {"application_id": application_id, "company_id": company_id}

    try:
        if decision == "APPROVED":
            _invoke_async(RESULT_FUNCTION, payload)
            _invoke_async(PURGE_FUNCTION, payload)
        elif decision == "NEEDS_REVISION":
            _invoke_async(NOTIFY_FUNCTION, {**payload, "type": "NEEDS_REVISION"})
        elif decision == "REJECTED":
            _invoke_async(PURGE_FUNCTION, payload)
            _invoke_async(NOTIFY_FUNCTION, {**payload, "type": "REJECTED"})
    except RuntimeError as e:
        return _res(500, {"error": str(e)})

    return _res(200, {"status": new_status, "application_id": application_id})


def _res(status, body):
    return {
        "statusCode": status,
        "headers": {
            "Content-Type": "application/json",
            "Access-Control-Allow-Origin": "*",
        },
        "body": json.dumps(body),
    }
