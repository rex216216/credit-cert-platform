"""Stub verify Lambda — returns {valid: false} until crypto_core is wired."""

import json


def lambda_handler(event, context):
  body = event.get("body") or "{}"
  if isinstance(body, str):
    try:
      json.loads(body)
    except json.JSONDecodeError:
      return _response(400, {"message": "Bad Request"})

  return _response(200, {"valid": False})


def _response(status_code: int, payload: dict) -> dict:
  return {
    "statusCode": status_code,
    "headers": {"Content-Type": "application/json"},
    "body": json.dumps(payload),
  }
