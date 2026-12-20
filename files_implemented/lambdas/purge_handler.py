"""
Lambda: Purge handler — deletes all uploaded files for a company on
APPROVED or REJECTED decision (DESIGN.md §5.8).

Invoked async by reviewer_handler.py. Uses a dedicated IAM role that
holds s3:DeleteObject on uploads bucket only — no human role ever deletes.
"""

import os
import boto3

s3 = boto3.client("s3")
dynamodb = boto3.resource("dynamodb")

UPLOADS_BUCKET = os.environ["UPLOADS_BUCKET"]
TABLE = os.environ["APPLICATIONS_TABLE"]

ALLOWED_STATUSES = {"APPROVED", "REJECTED"}


def handler(event, context):
    company_id = event["company_id"]
    application_id = event["application_id"]

    app = dynamodb.Table(TABLE).get_item(
        Key={"application_id": application_id}
    ).get("Item")
    if not app:
        return {"status": "error", "error": "Application not found"}
    if app.get("company_id") != company_id:
        return {"status": "error", "error": "Company mismatch"}
    if app.get("status") not in ALLOWED_STATUSES:
        return {"status": "error", "error": f"Purge not allowed in status {app.get('status')}"}

    paginator = s3.get_paginator("list_objects_v2")
    pages = paginator.paginate(
        Bucket=UPLOADS_BUCKET,
        Prefix=f"{company_id}/{application_id}/",
    )

    deleted = 0
    for page in pages:
        objects = page.get("Contents", [])
        if not objects:
            continue
        s3.delete_objects(
            Bucket=UPLOADS_BUCKET,
            Delete={"Objects": [{"Key": o["Key"]} for o in objects]},
        )
        deleted += len(objects)

    return {"status": "ok", "deleted": deleted, "application_id": application_id}
