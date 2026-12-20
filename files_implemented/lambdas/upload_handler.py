"""
Lambda: Upload / documents handler.

PUT/DELETE /v1/upload  — SME file operations (state-guarded, own company only).
GET    /v1/documents   — Employee/Reviewer lists an application's files with
                         presigned download URLs (read-only).
"""

import json
import os
import re
import boto3
from botocore.exceptions import ClientError
from datetime import datetime, timezone

from auth_utils import parse_groups, require_company_id

_FILENAME_RE = re.compile(r"^[^/\\]+\.pdf$", re.IGNORECASE)

dynamodb = boto3.resource("dynamodb")
s3 = boto3.client("s3")

TABLE          = os.environ["APPLICATIONS_TABLE"]
UPLOADS_BUCKET = os.environ["UPLOADS_BUCKET"]
SCORING_BUCKET = os.environ.get("SCORING_BUCKET", "")


def _groups(claims):
    return parse_groups(claims)


def handler(event, context):
    claims      = event["requestContext"]["authorizer"]["claims"]
    http_method = event["httpMethod"]
    path        = event.get("path", "")
    qs          = event.get("queryStringParameters") or {}
    groups      = _groups(claims)

    # ---- GET /v1/documents : list files for an application
    if http_method == "GET" and "documents" in path:
        allowed = set(groups) & {"Employee", "Reviewer", "SME"}
        if not allowed:
            return _resp(403, {"error": "Not authorized to view documents"})
        company_id = require_company_id(claims) if (set(groups) & {"SME"}) else None
        return _list_documents(qs.get("application_id"), company_id=company_id)

    # ---- GET /v1/scoring : employee scoring record (Employee/Reviewer)
    if http_method == "GET" and "scoring" in path:
        if not (set(groups) & {"Employee", "Reviewer"}):
            return _resp(403, {"error": "Only Employee/Reviewer may view scoring records"})
        return _get_scoring(qs.get("application_id"))

    # ---- PUT/DELETE /v1/upload : SME file operations
    if not (set(groups) & {"SME"}):
        return _resp(403, {"error": "Only SME users may upload or delete files"})
    company_id = require_company_id(claims)
    if not company_id:
        return _resp(400, {"error": "custom:company_id required on SME user"})
    body = json.loads(event.get("body") or "{}")
    application_id = body.get("application_id")
    filename = body.get("filename")

    if not application_id:
        return _resp(400, {"error": "application_id required"})
    if not filename or not _FILENAME_RE.match(filename) or ".." in filename:
        return _resp(400, {"error": "filename must be a simple PDF name (e.g. invoice.pdf)"})

    table = dynamodb.Table(TABLE)
    item = table.get_item(Key={"application_id": application_id}).get("Item")
    if not item:
        return _resp(404, {"error": "Application not found"})
    if item.get("company_id") != company_id:
        return _resp(403, {"error": "Forbidden"})
    if item.get("status") != "DRAFT":
        return _resp(409, {"error": "File operations not allowed — application is locked"})

    key = f"{company_id}/{application_id}/{filename}"

    if http_method == "DELETE":
        s3.delete_object(Bucket=UPLOADS_BUCKET, Key=key)
        return _resp(200, {"deleted": key})

    # PUT — presigned upload URL
    presigned = s3.generate_presigned_url(
        "put_object",
        Params={"Bucket": UPLOADS_BUCKET, "Key": key, "ContentType": "application/pdf"},
        ExpiresIn=900,
    )
    return _resp(200, {"upload_url": presigned, "key": key})


def _list_documents(application_id, company_id=None):
    if not application_id:
        return _resp(400, {"error": "application_id required"})

    app = dynamodb.Table(TABLE).get_item(
        Key={"application_id": application_id}
    ).get("Item")
    if not app:
        return _resp(404, {"error": "Application not found"})
    if company_id and app.get("company_id") != company_id:
        return _resp(403, {"error": "Forbidden"})

    prefix = f"{app['company_id']}/{application_id}/"
    resp = s3.list_objects_v2(Bucket=UPLOADS_BUCKET, Prefix=prefix)

    docs = []
    for obj in resp.get("Contents", []):
        # Skip the "folder" placeholder if present
        if obj["Key"].endswith("/"):
            continue
        url = s3.generate_presigned_url(
            "get_object",
            Params={"Bucket": UPLOADS_BUCKET, "Key": obj["Key"]},
            ExpiresIn=900,  # 15 minutes
        )
        docs.append({
            "filename": obj["Key"].split("/")[-1],
            "url": url,
            "size": obj.get("Size", 0),
        })

    return _resp(200, {"documents": docs, "application_id": application_id})


def _get_scoring(application_id):
    if not application_id:
        return _resp(400, {"error": "application_id required"})
    if not SCORING_BUCKET:
        return _resp(500, {"error": "SCORING_BUCKET not configured"})

    app = dynamodb.Table(TABLE).get_item(
        Key={"application_id": application_id}
    ).get("Item")
    if not app:
        return _resp(404, {"error": "Application not found"})

    key = f"{app['company_id']}/{application_id}/scoring.json"
    try:
        obj = s3.get_object(Bucket=SCORING_BUCKET, Key=key)
        scoring = json.loads(obj["Body"].read())
    except ClientError as e:
        if e.response["Error"]["Code"] in ("NoSuchKey", "404"):
            return _resp(404, {"error": "Scoring record not found"})
        raise

    return _resp(200, {"scoring": scoring, "application_id": application_id})


def _resp(status, body):
    return {
        "statusCode": status,
        "headers": {
            "Content-Type": "application/json",
            "Access-Control-Allow-Origin": "*",
        },
        "body": json.dumps(body),
    }
