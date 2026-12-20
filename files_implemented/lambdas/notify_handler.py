"""
Lambda: Notify handler — sends SES emails for 3 workflow events.

Invoked async by apply_handler (CONFIRM), reviewer_handler (NEEDS_REVISION,
REJECTED), and result_handler (RESULT with presigned download link).

SES sandbox note: emails only deliver to verified addresses. Set
SES_OVERRIDE_RECIPIENT in the env to redirect ALL notifications to a single
test inbox (useful when the Cognito test users' emails aren't verified).
"""

import os
import boto3

ses = boto3.client("ses")
dynamodb = boto3.resource("dynamodb")

TABLE = os.environ["APPLICATIONS_TABLE"]
SENDER = os.environ["SES_SENDER"]  # must be verified in SES
OVERRIDE_RECIPIENT = os.environ.get("SES_OVERRIDE_RECIPIENT", "").strip()

TEMPLATES = {
    "CONFIRM": {
        "subject": "Your application has been received",
        "body": (
            "Dear Applicant,\n\n"
            "Your application ({application_id}) has been submitted successfully "
            "and is now under review.\n\n"
            "You will be notified once a decision has been made.\n\n"
            "Credit Rating Certificate System"
        ),
    },
    "NEEDS_REVISION": {
        "subject": "Additional documents required for your application",
        "body": (
            "Dear Applicant,\n\n"
            "Your application ({application_id}) requires additional documents.\n\n"
            "Please log in and upload the required files, then resubmit.\n\n"
            "Credit Rating Certificate System"
        ),
    },
    "REJECTED": {
        "subject": "Your application has been rejected",
        "body": (
            "Dear Applicant,\n\n"
            "We regret to inform you that your application ({application_id}) "
            "has not been accepted.\n\n"
            "Credit Rating Certificate System"
        ),
    },
    "RESULT": {
        "subject": "Your Credit Rating Certificate is ready",
        "body": (
            "Dear Applicant,\n\n"
            "Your Credit Rating Certificate for application ({application_id}) "
            "is ready for download.\n\n"
            "Please log in to the Credit Rating Certificate portal to download "
            "your Result ZIP. The download link in the portal is valid for 48 "
            "hours after issuance.\n\n"
            "Credit Rating Certificate System"
        ),
    },
}


def handler(event, context):
    notify_type = event.get("type")
    application_id = event.get("application_id")
    company_id = event.get("company_id")
    presigned_url = event.get("presigned_url", "")

    if notify_type not in TEMPLATES:
        return {"status": "error", "message": f"Unknown type: {notify_type}"}

    # Look up recipient email from applications table
    item = dynamodb.Table(TABLE).get_item(
        Key={"application_id": application_id}
    ).get("Item", {})
    recipient = OVERRIDE_RECIPIENT or item.get("email")

    if not recipient:
        return {"status": "error", "message": "No email found for application"}

    tmpl = TEMPLATES[notify_type]
    body = tmpl["body"].format(
        application_id=application_id,
        presigned_url=presigned_url,
    )

    ses.send_email(
        Source=SENDER,
        Destination={"ToAddresses": [recipient]},
        Message={
            "Subject": {"Data": tmpl["subject"]},
            "Body": {"Text": {"Data": body}},
        },
    )

    return {
        "status": "ok",
        "type": notify_type,
        "application_id": application_id,
        "recipient": recipient,
        "overridden": bool(OVERRIDE_RECIPIENT),
    }
