"""
Lambda: Applications handler — create and list applications.

Routes:
  POST /v1/applications          -> create new application (DRAFT)
  GET  /v1/applications/status   -> list applications, filtered by role

Role filtering (from Cognito group claim):
  User     -> only own company's applications
  Employee -> applications in EMPLOYEE_REVIEW
  Reviewer -> applications in REVIEWER_REVIEW
"""

import json
import os
import uuid
import boto3
from datetime import datetime, timezone
from boto3.dynamodb.conditions import Attr, Key

from auth_utils import parse_groups, require_company_id

dynamodb = boto3.resource("dynamodb")
TABLE = os.environ["APPLICATIONS_TABLE"]


def _claims(event):
    return (event.get("requestContext", {})
                 .get("authorizer", {})
                 .get("claims", {})) or {}


def _groups(claims):
    return parse_groups(claims)


def handler(event, context):
    method = event.get("httpMethod", "")
    path   = event.get("path", "")
    claims = _claims(event)
    groups = _groups(claims)
    email  = claims.get("email", "")
    company_id = require_company_id(claims)

    # Role enforcement (DESIGN.md §2)
    if method == "POST":
        if not (set(groups) & {"SME"}):
            return _resp(403, {"error": "Only SME users may create applications"})
        if not company_id:
            return _resp(400, {"error": "custom:company_id required on SME user"})
    if method == "GET" and not (set(groups) & {"SME", "Employee", "Reviewer"}):
        return _resp(403, {"error": "Not authorized to view applications"})

    table = dynamodb.Table(TABLE)

    # ---- POST /v1/applications : create new application ----------------
    if method == "POST":
        application_id = f"APP-{uuid.uuid4().hex[:8].upper()}"
        now = datetime.now(timezone.utc).isoformat()
        table.put_item(Item={
            "application_id": application_id,
            "company_id":     company_id,
            "status":         "DRAFT",
            "email":          email,
            "created_at":     now,
            "updated_at":     now,
        })
        return _resp(200, {"application_id": application_id,
                           "company_id": company_id, "status": "DRAFT"})

    # ---- GET /v1/applications/status : list, filtered by role ----------
    if method == "GET":
        if "Employee" in groups:
            resp = table.scan(FilterExpression=Attr("status").eq("EMPLOYEE_REVIEW"))
        elif "Reviewer" in groups:
            resp = table.scan(FilterExpression=Attr("status").eq("REVIEWER_REVIEW"))
        else:
            if not company_id:
                return _resp(400, {"error": "custom:company_id required on SME user"})
            resp = table.scan(FilterExpression=Attr("company_id").eq(company_id))

        items = sorted(resp.get("Items", []),
                       key=lambda x: x.get("created_at", ""), reverse=True)
        return _resp(200, {"applications": items, "role": groups,
                           "company_id": company_id})

    return _resp(405, {"error": "Method not allowed"})


def _resp(status, body):
    return {
        "statusCode": status,
        "headers": {
            "Content-Type": "application/json",
            "Access-Control-Allow-Origin": "*",
        },
        "body": json.dumps(body, default=str),
    }
