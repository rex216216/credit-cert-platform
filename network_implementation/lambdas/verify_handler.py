"""Verify Lambda — calls crypto_core verify_certificate() (DESIGN.md §6)."""

import json
import os
import sys

# crypto_core modules are bundled into the deployment zip by provision_network.py
from kms_client import KmsHmacClient
from mapping_store import MappingStore
from service import verify_certificate

_kms = None
_store = None


def _clients():
  global _kms, _store
  if _kms is None:
    region = os.environ.get("AWS_REGION") or os.environ.get("REGION")
    _kms = KmsHmacClient(region_name=region)
    _store = MappingStore(os.environ["MAPPING_TABLE_NAME"], region_name=region)
  return _kms, _store


def lambda_handler(event, context):
  try:
    body = event.get("body") or "{}"
    if isinstance(body, str):
      blob = json.loads(body)
    else:
      blob = body
  except (json.JSONDecodeError, TypeError):
    return _response(400, {"message": "Bad Request"})

  if not isinstance(blob, dict) or "certificate" not in blob or "tag" not in blob:
    return _response(400, {"message": "Bad Request"})

  kms, store = _clients()
  try:
    valid = verify_certificate(kms, store, blob)
  except Exception:
    # DESIGN.md §7: failed verify must be opaque. Return {valid: false}
    # for ANY unexpected error (network/BotoCoreError/etc) so the caller
    # cannot distinguish expired vs tampered vs backend-fault.
    import traceback
    traceback.print_exc()
    valid = False
  return _response(200, {"valid": valid})


def _response(status_code: int, payload: dict) -> dict:
  return {
    "statusCode": status_code,
    "headers": {
      "Content-Type": "application/json",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Headers": "Content-Type,X-Api-Key",
    },
    "body": json.dumps(payload),
  }