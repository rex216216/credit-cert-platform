"""API Gateway REQUEST authorizer — IP allowlist + optional mTLS (DESIGN.md §5.6)."""

import ipaddress
import json
import os

import boto3
from boto3.dynamodb.conditions import Key

_ddb = None


def _table():
    global _ddb
    if _ddb is None:
        _ddb = boto3.resource("dynamodb").Table(os.environ["BANK_REGISTRY_TABLE"])
    return _ddb


def _parse_allowed_ips(raw) -> list:
    if raw is None:
        return []
    if isinstance(raw, list):
        return raw
    if isinstance(raw, set):
        return list(raw)
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, list) else [raw]
        except json.JSONDecodeError:
            return [raw]
    return []


def _ip_allowed(client_ip: str, allowed_cidrs: list) -> bool:
    if not allowed_cidrs:
        return False
    try:
        addr = ipaddress.ip_address(client_ip)
    except ValueError:
        return False
    for cidr in allowed_cidrs:
        try:
            if addr in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


def _cert_subject_matches(item: dict, client_cert: dict) -> bool:
    expected = item.get("client_cert_subject")
    if not expected:
        return True
    if not client_cert:
        return False
    subject = client_cert.get("subjectDN") or client_cert.get("subject") or ""
    return expected in subject or subject in expected


def _lookup_bank(api_key_id: str) -> dict | None:
    # GSI lookup by apiKeyId only — the raw API key is never stored at rest or
    # scanned; the plaintext secret lives only in API Gateway / the .env.
    if not api_key_id:
        return None
    resp = _table().query(
        IndexName="api_key_id-index",
        KeyConditionExpression=Key("api_key_id").eq(api_key_id),
    )
    items = [i for i in resp.get("Items", []) if i.get("status") == "active"]
    return items[0] if items else None


def _policy(effect: str, method_arn: str) -> dict:
    return {
        "principalId": "bank",
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Action": "execute-api:Invoke",
                    "Effect": effect,
                    "Resource": method_arn,
                }
            ],
        },
    }


def lambda_handler(event, context):
    method_arn = event.get("methodArn", "*")
    request_context = event.get("requestContext") or {}
    identity = request_context.get("identity") or {}
    source_ip = identity.get("sourceIp", "")
    api_key_id = identity.get("apiKeyId", "")
    client_cert = identity.get("clientCert") or {}

    print(f"[authorizer] source_ip={source_ip!r} api_key_id={api_key_id!r}")

    try:
        item = _lookup_bank(api_key_id)
        print(f"[authorizer] lookup result: {item is not None}")
        if not item:
            return _policy("Deny", method_arn)

        allowed = _parse_allowed_ips(item.get("allowed_source_ips"))
        ip_ok = _ip_allowed(source_ip, allowed)
        print(f"[authorizer] allowed_ips={allowed} ip_ok={ip_ok}")
        if not ip_ok:
            return _policy("Deny", method_arn)
        cert_ok = _cert_subject_matches(item, client_cert)
        print(f"[authorizer] cert_ok={cert_ok}")
        if not cert_ok:
            return _policy("Deny", method_arn)

        return _policy("Allow", method_arn)
    except Exception as e:
        import traceback

        print(f"[authorizer] EXCEPTION: {e}")
        traceback.print_exc()
        return _policy("Deny", method_arn)
