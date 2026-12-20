"""Local unit tests for network Lambda handlers (no AWS credentials)."""

import json
import os
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

ROOT = Path(__file__).resolve().parent.parent
LAMBDAS = ROOT / "lambdas"
CRYPTO_CORE = ROOT.parent / "files_implemented" / "crypto_core"
sys.path.insert(0, str(LAMBDAS))
sys.path.insert(0, str(CRYPTO_CORE))


def test_stub_handler_valid_json():
  from stub_handler import lambda_handler

  event = {"body": json.dumps({"certificate": "YQ==", "tag": "YQ=="})}
  resp = lambda_handler(event, None)
  assert resp["statusCode"] == 200
  assert json.loads(resp["body"]) == {"valid": False}


def test_stub_handler_bad_json():
  from stub_handler import lambda_handler

  event = {"body": "not-json"}
  resp = lambda_handler(event, None)
  assert resp["statusCode"] == 400


def test_authorizer_allows_matching_ip():
  # Lookup now goes through the api_key_id GSI only — the raw x-api-key
  # header value is never read or scanned. (Same path as
  # test_authorizer_allows_via_gsi_api_key_id; kept as an explicit
  # "happy path with apiKeyId in identity" assertion.)
  from authorizer_handler import lambda_handler

  mock_table = MagicMock()
  mock_table.query.return_value = {
    "Items": [
      {
        "bank_id": "BANK-DEMO-01",
        "api_key_id": "key-abc",
        "allowed_source_ips": ["203.0.113.10/32"],
        "status": "active",
      }
    ]
  }

  event = {
    "methodArn": "arn:aws:execute-api:us-east-1:123:abc/dev/POST/v1/verify",
    "headers": {},
    "requestContext": {
      "identity": {"sourceIp": "203.0.113.10", "apiKeyId": "key-abc"},
    },
  }

  with patch.dict(os.environ, {"BANK_REGISTRY_TABLE": "credit-cert-banks-dev"}):
    with patch("authorizer_handler._table", return_value=mock_table):
      policy = lambda_handler(event, None)

  assert policy["policyDocument"]["Statement"][0]["Effect"] == "Allow"
  mock_table.query.assert_called_once()
  mock_table.scan.assert_not_called()


def test_authorizer_allows_via_gsi_api_key_id():
  from authorizer_handler import lambda_handler

  mock_table = MagicMock()
  mock_table.query.return_value = {
    "Items": [
      {
        "bank_id": "BANK-DEMO-01",
        "api_key_id": "key-abc",
        "allowed_source_ips": ["203.0.113.10/32"],
        "status": "active",
      }
    ]
  }

  event = {
    "methodArn": "arn:aws:execute-api:us-east-1:123:abc/dev/POST/v1/verify",
    "headers": {},
    "requestContext": {
      "identity": {"sourceIp": "203.0.113.10", "apiKeyId": "key-abc"},
    },
  }

  with patch.dict(os.environ, {"BANK_REGISTRY_TABLE": "credit-cert-banks-dev"}):
    with patch("authorizer_handler._table", return_value=mock_table):
      policy = lambda_handler(event, None)

  assert policy["policyDocument"]["Statement"][0]["Effect"] == "Allow"
  mock_table.query.assert_called_once()
  mock_table.scan.assert_not_called()


def test_authorizer_denies_mtls_subject_mismatch():
  from authorizer_handler import lambda_handler

  mock_table = MagicMock()
  mock_table.query.return_value = {
    "Items": [
      {
        "bank_id": "BANK-DEMO-01",
        "api_key_id": "key-abc",
        "allowed_source_ips": ["203.0.113.10/32"],
        "client_cert_subject": "CN=expected-bank",
        "status": "active",
      }
    ]
  }

  event = {
    "methodArn": "arn:aws:execute-api:us-east-1:123:abc/dev/POST/v1/verify",
    "headers": {},
    "requestContext": {
      "identity": {
        "sourceIp": "203.0.113.10",
        "apiKeyId": "key-abc",
        "clientCert": {"subjectDN": "CN=wrong-bank"},
      },
    },
  }

  with patch.dict(os.environ, {"BANK_REGISTRY_TABLE": "credit-cert-banks-dev"}):
    with patch("authorizer_handler._table", return_value=mock_table):
      policy = lambda_handler(event, None)

  assert policy["policyDocument"]["Statement"][0]["Effect"] == "Deny"


def test_authorizer_denies_wrong_ip():
  from authorizer_handler import lambda_handler

  mock_table = MagicMock()
  mock_table.query.return_value = {
    "Items": [
      {
        "bank_id": "BANK-DEMO-01",
        "api_key_id": "key-abc",
        "allowed_source_ips": ["203.0.113.10/32"],
        "status": "active",
      }
    ]
  }

  event = {
    "methodArn": "arn:aws:execute-api:us-east-1:123:abc/dev/POST/v1/verify",
    "headers": {},
    "requestContext": {
      "identity": {"sourceIp": "198.51.100.1", "apiKeyId": "key-abc"},
    },
  }

  with patch.dict(os.environ, {"BANK_REGISTRY_TABLE": "credit-cert-banks-dev"}):
    with patch("authorizer_handler._table", return_value=mock_table):
      policy = lambda_handler(event, None)

  assert policy["policyDocument"]["Statement"][0]["Effect"] == "Deny"


def test_authorizer_parse_allowed_ips():
  from authorizer_handler import _parse_allowed_ips

  assert _parse_allowed_ips('["1.2.3.4/32"]') == ["1.2.3.4/32"]
  assert _parse_allowed_ips(["10.0.0.0/8"]) == ["10.0.0.0/8"]


def test_verify_handler_valid():
  from verify_handler import lambda_handler

  event = {"body": json.dumps({"certificate": "YQ==", "tag": "YQ=="})}
  mock_kms = MagicMock()
  mock_store = MagicMock()
  with patch("verify_handler._clients", return_value=(mock_kms, mock_store)):
    with patch("verify_handler.verify_certificate", return_value=True):
      resp = lambda_handler(event, None)
  assert resp["statusCode"] == 200
  assert json.loads(resp["body"]) == {"valid": True}


def test_verify_handler_invalid():
  from verify_handler import lambda_handler

  event = {"body": json.dumps({"certificate": "YQ==", "tag": "YQ=="})}
  mock_kms = MagicMock()
  mock_store = MagicMock()
  with patch("verify_handler._clients", return_value=(mock_kms, mock_store)):
    with patch("verify_handler.verify_certificate", return_value=False):
      resp = lambda_handler(event, None)
  assert resp["statusCode"] == 200
  assert json.loads(resp["body"]) == {"valid": False}


def test_verify_handler_bad_json():
  from verify_handler import lambda_handler

  event = {"body": "not-json"}
  resp = lambda_handler(event, None)
  assert resp["statusCode"] == 400


def test_verify_handler_missing_fields():
  from verify_handler import lambda_handler

  event = {"body": json.dumps({"certificate": "YQ=="})}
  resp = lambda_handler(event, None)
  assert resp["statusCode"] == 400


def test_verify_handler_returns_invalid_on_unexpected_exception():
  # DESIGN.md §7: failed verify must be opaque. Any unexpected error
  # (BotoCoreError, network blip, transient KMS hiccup) must NOT propagate
  # as a 502 — the caller must always see 200 {valid: false}, indistinguishable
  # from a tampered/expired/never-existed cert.
  from verify_handler import lambda_handler

  event = {"body": json.dumps({"certificate": "YQ==", "tag": "YQ=="})}
  mock_kms = MagicMock()
  mock_store = MagicMock()
  with patch("verify_handler._clients", return_value=(mock_kms, mock_store)):
    with patch(
      "verify_handler.verify_certificate",
      side_effect=RuntimeError("simulated network blip"),
    ):
      resp = lambda_handler(event, None)
  assert resp["statusCode"] == 200
  assert json.loads(resp["body"]) == {"valid": False}