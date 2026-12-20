#!/usr/bin/env python3
"""Fetch the bank demo API key value from API Gateway into .env (does not print the value)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import boto3

ROOT = Path(__file__).resolve().parent.parent


def _set_env_line(env_path: Path, key: str, value: str) -> None:
    lines = env_path.read_text(encoding="utf-8").splitlines() if env_path.exists() else []
    out, found = [], False
    for ln in lines:
        if ln.split("=", 1)[0].strip() == key:
            out.append(f"{key}={value}")
            found = True
        else:
            out.append(ln)
    if not found:
        out.append(f"{key}={value}")
    env_path.write_text("\n".join(out) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--env", default="dev")
    parser.add_argument("--region", default="us-east-1")
    args = parser.parse_args()

    state_path = ROOT / "network_implementation" / f"network-state-{args.env}.json"
    if not state_path.exists():
        print(f"fetch_api_key: missing {state_path}", file=sys.stderr)
        return 1

    state = json.loads(state_path.read_text(encoding="utf-8"))
    api_key_id = state.get("api_key_id")
    if not api_key_id:
        print("fetch_api_key: network state has no api_key_id", file=sys.stderr)
        return 1

    client = boto3.client("apigateway", region_name=args.region)
    resp = client.get_api_key(apiKey=api_key_id, includeValue=True)
    value = resp.get("value")
    if not value:
        print("fetch_api_key: API Gateway returned no value", file=sys.stderr)
        return 1

    env_path = ROOT / ".env"
    _set_env_line(env_path, "API_GATEWAY_API_KEY", value)
    print(f"fetch_api_key: wrote API_GATEWAY_API_KEY to {env_path.name} (value not printed)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
