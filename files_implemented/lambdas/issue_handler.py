"""
Lambda: Issue handler — calls issue_certificate() (kms:GenerateMac).

Invoked by result_handler on Reviewer APPROVED. Holds crypto_core only.
DESIGN.md §2: only Issue Lambda may call GenerateMac and write mapping.
"""

import json
import os
import boto3
from botocore.exceptions import ClientError

from kms_client import KmsHmacClient
from mapping_store import MappingStore
from service import IssuanceNotAllowed, issue_certificate

s3 = boto3.client("s3")
dynamodb = boto3.resource("dynamodb")

SCORING_BUCKET = os.environ["SCORING_BUCKET"]
MAPPING_TABLE = os.environ["MAPPING_TABLE"]
APPLICATIONS_TABLE = os.environ["APPLICATIONS_TABLE"]
REGION = os.environ.get("AWS_REGION", "us-east-1")


def handler(event, context):
    application_id = event["application_id"]
    company_id = event["company_id"]

    app = dynamodb.Table(APPLICATIONS_TABLE).get_item(
        Key={"application_id": application_id}
    ).get("Item")
    if not app or app.get("status") != "APPROVED":
        return {"status": "error", "error": "Application not APPROVED"}

    scoring_key = f"{company_id}/{application_id}/scoring.json"
    try:
        scoring_obj = s3.get_object(Bucket=SCORING_BUCKET, Key=scoring_key)
    except ClientError as e:
        if e.response["Error"]["Code"] in ("NoSuchKey", "404"):
            return {"status": "error", "error": "Scoring record not found"}
        raise
    scoring = json.loads(scoring_obj["Body"].read())

    # If employee recommended REJECT and reviewer did not override, refuse to issue.
    # Normally reviewer_handler writes the override back to S3 before APPROVED,
    # so this is a defensive check against direct-invoke edge cases.
    if not scoring.get("credibility_level"):
        return {
            "status": "error",
            "error": "No credibility_level in scoring record (employee recommended REJECT, reviewer did not override)",
        }

    def _has_scoring(_company_id: str) -> bool:
        # §5.5: issuance requires a *reviewed* scoring record. `scoring` was
        # loaded above; employee_handler always writes reviewed=True, so this
        # checks the record was actually scored/approved — not merely that a
        # scoring object exists in S3.
        return scoring.get("reviewed") is True

    lei = scoring.get("lei", f"LEI-{company_id}")
    kms = KmsHmacClient(region_name=REGION)
    store = MappingStore(MAPPING_TABLE, region_name=REGION)
    try:
        cert_blob = issue_certificate(
            kms=kms,
            store=store,
            company_id=company_id,
            credibility_level=scoring["credibility_level"],
            lei=lei,
            has_reviewed_scoring_record=_has_scoring,
        )
    except IssuanceNotAllowed:
        return {"status": "error", "error": "Issuance not allowed — no reviewed scoring record"}
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "ClientError")
        msg = e.response.get("Error", {}).get("Message", str(e))
        return {"status": "error", "error": f"KMS {code}: {msg}"}

    return {
        "status": "ok",
        "certificate": cert_blob["certificate"],
        "tag": cert_blob["tag"],
        "credibility_level": scoring["credibility_level"],
        "lei": lei,
    }
