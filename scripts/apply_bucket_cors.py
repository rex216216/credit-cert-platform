#!/usr/bin/env python3
"""Apply cors.json to one or more S3 buckets (browser uploads/downloads)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import boto3

ROOT = Path(__file__).resolve().parent.parent
CORS_FILE = ROOT / "cors.json"


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: apply_bucket_cors.py BUCKET [BUCKET ...]", file=sys.stderr)
        return 1

    rules = json.loads(CORS_FILE.read_text(encoding="utf-8"))
    s3 = boto3.client("s3")
    for bucket in sys.argv[1:]:
        s3.put_bucket_cors(Bucket=bucket, CORSConfiguration=rules)
        print(f"applied CORS to {bucket}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
