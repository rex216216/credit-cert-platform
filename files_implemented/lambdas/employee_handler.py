"""
Lambda: Employee scoring handler — transitions EMPLOYEE_REVIEW → REVIEWER_REVIEW.

Triggered by Employee submitting a recommendation (POST /v1/employee/score).
Guards: application must be in EMPLOYEE_REVIEW state.
On success: writes scoring record to scoring bucket, updates application
status to REVIEWER_REVIEW.

The scoring record's `recommendation` field is one of:
  - "SCORE"  — with `credibility_level`, normal scoring path
  - "REJECT" — without `credibility_level`, employee recommends rejection
               (DESIGN.md §1: "rejects with a reason (insufficient data /
               not accepted)"). Notes carry the reason.

Either way the reviewer makes the final call. If the reviewer approves a
REJECT recommendation, reviewer_handler requires a credibility_level
override and writes it back to the scoring record before issuing.
"""

import json
import os
import boto3
from datetime import datetime, timezone

from auth_utils import parse_groups

dynamodb = boto3.resource("dynamodb")
s3 = boto3.client("s3")

TABLE = os.environ["APPLICATIONS_TABLE"]
SCORING_BUCKET = os.environ["SCORING_BUCKET"]

VALID_DECISIONS = {"SCORE", "REJECT"}
VALID_LEVELS = {"AAA", "AA", "A", "BBB", "BB", "B", "CCC"}


def _groups(claims):
    return parse_groups(claims)


def handler(event, context):
    claims = event["requestContext"]["authorizer"]["claims"]
    if "Employee" not in _groups(claims):
        return _res(403, {"error": "Only Employee may submit scores"})
    employee_id = claims["sub"]
    body = json.loads(event.get("body") or "{}")
    application_id = body.get("application_id")
    decision = (body.get("decision") or "SCORE").upper()
    credibility_level = body.get("credibility_level")
    notes = (body.get("notes") or "").strip()

    if not application_id or decision not in VALID_DECISIONS:
        return _res(400, {"error": f"application_id and decision ({', '.join(sorted(VALID_DECISIONS))}) required"})

    if decision == "SCORE":
        if not credibility_level or credibility_level not in VALID_LEVELS:
            return _res(400, {"error": f"credibility_level (one of {sorted(VALID_LEVELS)}) required for SCORE"})
    else:  # REJECT
        if not notes:
            return _res(400, {"error": "notes (reason) required for REJECT"})

    table = dynamodb.Table(TABLE)
    app = table.get_item(Key={"application_id": application_id}).get("Item")
    if not app:
        return _res(404, {"error": "Application not found"})
    if app.get("status") != "EMPLOYEE_REVIEW":
        return _res(409, {"error": "Application not in EMPLOYEE_REVIEW state"})

    company_id = app["company_id"]
    scored_at = datetime.now(timezone.utc).isoformat()

    scoring_record = {
        "application_id": application_id,
        "company_id": company_id,
        "employee_id": employee_id,
        "recommendation": decision,
        "notes": notes,
        "scored_at": scored_at,
        "reviewed": True,
    }
    if decision == "SCORE":
        scoring_record["credibility_level"] = credibility_level

    s3.put_object(
        Bucket=SCORING_BUCKET,
        Key=f"{company_id}/{application_id}/scoring.json",
        Body=json.dumps(scoring_record),
        ContentType="application/json",
    )

    try:
        table.update_item(
            Key={"application_id": application_id},
            UpdateExpression="SET #s = :review, employee_id = :eid, updated_at = :now",
            ConditionExpression="#s = :emp_review",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={
                ":review": "REVIEWER_REVIEW",
                ":emp_review": "EMPLOYEE_REVIEW",
                ":eid": employee_id,
                ":now": scored_at,
            },
        )
    except dynamodb.meta.client.exceptions.ConditionalCheckFailedException:
        return _res(409, {"error": "Application not in EMPLOYEE_REVIEW state"})

    return _res(200, {
        "status": "REVIEWER_REVIEW",
        "application_id": application_id,
        "recommendation": decision,
    })


def _res(status, body):
    return {
        "statusCode": status,
        "headers": {
            "Content-Type": "application/json",
            "Access-Control-Allow-Origin": "*",
        },
        "body": json.dumps(body),
    }
