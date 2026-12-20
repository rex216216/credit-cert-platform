"""
Lambda: Result generation handler — generates Result.json + Result.txt,
zips them, writes to results bucket, generates presigned URL, emails User.

Result artifact layout (DESIGN.md §6 — do NOT use LEI as the verification
target; the opaque certificate still carries the internal company id for the
KMS key lookup):
  - Result.json: public-facing data for the company — LEI (not the internal
    company_id), credibility level, issued-at, and the opaque base64
    certificate. The tag is deliberately NOT included here.
  - Result.txt:  the HMAC tag only (one line), kept separate from Result.json
    so the verification material is split from the data file.

Invoked async by reviewer_handler.py on APPROVED decision.
Invokes issue_handler for kms:GenerateMac (DESIGN.md §2).
"""

import io
import json
import logging
import os
import zipfile
import boto3
from datetime import datetime, timezone

dynamodb = boto3.resource("dynamodb")
s3 = boto3.client("s3")
lambda_client = boto3.client("lambda")

logger = logging.getLogger()
logger.setLevel(logging.INFO)

TABLE          = os.environ["APPLICATIONS_TABLE"]
RESULTS_BUCKET = os.environ["RESULTS_BUCKET"]
NOTIFY_FUNCTION = os.environ.get("NOTIFY_FUNCTION", "")
ISSUE_FUNCTION  = os.environ.get("ISSUE_FUNCTION", "")
PRESIGNED_EXPIRY = 48 * 3600  # 48 hours


def _mark_issuance_failed(application_id: str, err: str) -> None:
    now = datetime.now(timezone.utc).isoformat()
    dynamodb.Table(TABLE).update_item(
        Key={"application_id": application_id},
        UpdateExpression="SET #s = :failed, issuance_error = :err, updated_at = :now",
        ExpressionAttributeNames={"#s": "status"},
        ExpressionAttributeValues={
            ":failed": "ISSUANCE_FAILED",
            ":err": err[:500],
            ":now": now,
        },
    )


def _parse_issue_response(issue_resp: dict) -> dict:
    if issue_resp.get("StatusCode", 200) >= 300:
        return {"status": "error", "error": f"issue invoke HTTP {issue_resp.get('StatusCode')}"}
    if issue_resp.get("FunctionError"):
        raw = issue_resp["Payload"].read()
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            return {"status": "error", "error": raw.decode("utf-8", errors="replace")[:500]}
        msg = payload.get("errorMessage") or payload.get("error") or issue_resp["FunctionError"]
        return {"status": "error", "error": str(msg)[:500]}
    return json.loads(issue_resp["Payload"].read())


def handler(event, context):
    application_id = event.get("application_id")
    company_id = event.get("company_id")
    if not application_id or not company_id:
        return {"status": "error", "error": "application_id and company_id required"}

    try:
        return _run(application_id, company_id)
    except Exception as exc:
        logger.exception("result_handler failed for %s", application_id)
        try:
            _mark_issuance_failed(application_id, str(exc))
        except Exception:
            logger.exception("failed to mark ISSUANCE_FAILED for %s", application_id)
        return {"status": "error", "error": str(exc), "application_id": application_id}


def _run(application_id: str, company_id: str) -> dict:
    if not ISSUE_FUNCTION:
        _mark_issuance_failed(application_id, "ISSUE_FUNCTION not configured")
        return {"status": "error", "error": "ISSUE_FUNCTION not configured"}

    app = dynamodb.Table(TABLE).get_item(
        Key={"application_id": application_id}
    ).get("Item")
    existing_url = (app or {}).get("presigned_url")
    if existing_url:
        logger.info("Skipping issuance for %s — presigned_url already set", application_id)
        return {
            "status": "ok",
            "already_issued": True,
            "application_id": application_id,
            "presigned_url": existing_url,
        }

    issue_resp = lambda_client.invoke(
        FunctionName=ISSUE_FUNCTION,
        InvocationType="RequestResponse",
        Payload=json.dumps({
            "application_id": application_id,
            "company_id": company_id,
        }),
    )
    issue_payload = _parse_issue_response(issue_resp)
    if issue_payload.get("status") != "ok":
        err = issue_payload.get("error", "issuance failed")
        _mark_issuance_failed(application_id, err)
        return {"status": "error", "error": err, "application_id": application_id}

    credibility_level = issue_payload["credibility_level"]
    lei = issue_payload["lei"]
    certificate_b64 = issue_payload["certificate"]
    tag_b64 = issue_payload["tag"]
    now = datetime.now(timezone.utc).isoformat()

    # Result.json: public-facing company data + the opaque certificate.
    # No internal company_id, and no tag (the tag lives in Result.txt).
    result_json = {
        "application_id": application_id,
        "lei": lei,
        "credibility_level": credibility_level,
        "issued_at": now,
        "certificate": certificate_b64,
    }
    # Result.txt: the HMAC tag only (one line), separate from Result.json.
    result_txt = tag_b64 + "\n"

    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Result.json", json.dumps(result_json, indent=2))
        zf.writestr("Result.txt",  result_txt)
    zip_buffer.seek(0)

    zip_key = f"{company_id}/{application_id}/result.zip"
    s3.put_object(
        Bucket=RESULTS_BUCKET, Key=zip_key,
        Body=zip_buffer.read(), ContentType="application/zip",
    )

    presigned_url = s3.generate_presigned_url(
        "get_object",
        Params={"Bucket": RESULTS_BUCKET, "Key": zip_key},
        ExpiresIn=PRESIGNED_EXPIRY,
    )

    dynamodb.Table(TABLE).update_item(
        Key={"application_id": application_id},
        UpdateExpression="SET presigned_url = :url, updated_at = :now",
        ExpressionAttributeValues={":url": presigned_url, ":now": now},
    )

    if NOTIFY_FUNCTION:
        lambda_client.invoke(
            FunctionName=NOTIFY_FUNCTION, InvocationType="Event",
            Payload=json.dumps({
                "type": "RESULT", "company_id": company_id,
                "application_id": application_id, "presigned_url": presigned_url,
            }),
        )

    return {"status": "ok", "application_id": application_id,
            "presigned_url": presigned_url}
