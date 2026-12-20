"""
Demo seed script — creates one KMS HMAC key, issues one real certificate,
and prints curl commands to verify it against the live API.

Requires:
    pip install boto3
    AWS credentials with kms:CreateKey, kms:GenerateMac,
    dynamodb:PutItem on credit-cert-mapping-dev

Run from the project root:

    python demo_seed.py --api-key YOUR_API_KEY

The API key is read from API_GATEWAY_API_KEY in root .env (run scripts/fetch_api_key.py).
Optionally copies demo_result.zip to files_implemented/frontend/public/ for Bank view.
"""

import base64
import io
import json
import sys
import os
import zipfile
from pathlib import Path

from project_env import get_api_key, load_project_env
from resource_names import dynamodb_table

load_project_env()

CRYPTO_CORE = Path(__file__).resolve().parent / "files_implemented" / "crypto_core"
sys.path.insert(0, str(CRYPTO_CORE))

from kms_client import KmsHmacClient
from mapping_store import MappingStore
from service import issue_certificate

REGION          = "us-east-1"
ENV             = os.environ.get("CREDIT_CERT_ENV", "dev")
MAPPING_TABLE   = dynamodb_table("mapping", ENV)
NETWORK_STATE   = Path(__file__).resolve().parent / "network_implementation" / "network-state-dev.json"

DEMO_COMPANY_ID = "DEMO-C001"
DEMO_LEI        = "LEI-DEMO-0001"
DEMO_LEVEL      = "A"


def load_network_state() -> dict:
    if not NETWORK_STATE.exists():
        print(f"[error] network-state-dev.json not found at {NETWORK_STATE}")
        print("        Run provision_network.py first.")
        sys.exit(1)
    return json.loads(NETWORK_STATE.read_text())


def flip_one_byte(b64: str) -> str:
    raw = bytearray(base64.b64decode(b64))
    raw[-1] ^= 0xFF
    return base64.b64encode(bytes(raw)).decode("ascii")


def upgrade_rating(cert_b64: str) -> str:
    raw = base64.b64decode(cert_b64)
    data = json.loads(raw.decode("utf-8"))
    data["credibilityLevel"] = "AAA"
    tampered = json.dumps(data, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return base64.b64encode(tampered).decode("ascii")


def print_curl(label: str, invoke_url: str, api_key: str, cert_b64: str, tag_b64: str):
    body = json.dumps({"certificate": cert_b64, "tag": tag_b64})
    print(f"\n--- {label} ---")
    print(
        f'curl -s -X POST "{invoke_url}/v1/verify" \\\n'
        f'  -H "x-api-key: {api_key}" \\\n'
        f'  -H "Content-Type: application/json" \\\n'
        f"  -d '{body}'"
    )


def write_result_zip(root: Path, cert_b64: str, tag_b64: str) -> Path:
    """Result ZIP — Result.json (LEI + certificate) + Result.txt (tag only).
    Matches result_handler.py / BankView.jsx format."""
    zip_path = root / "demo_result.zip"
    result_json = json.dumps({
        "lei": DEMO_LEI,
        "credibility_level": DEMO_LEVEL,
        "certificate": cert_b64,
    }, indent=2)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Result.json", result_json)
        zf.writestr("Result.txt", tag_b64 + "\n")
    zip_path.write_bytes(buf.getvalue())
    return zip_path


def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api-key", default=None,
                        help="Bank API key (or set API_GATEWAY_API_KEY in .env)")
    args = parser.parse_args()

    state  = load_network_state()
    invoke = state["invoke_url"]
    apikey = args.api_key or get_api_key()
    if not apikey:
        print("[error] API key required: set API_GATEWAY_API_KEY in .env or pass --api-key")
        print("        Run: python scripts/fetch_api_key.py")
        sys.exit(1)

    print(f"Region        : {REGION}")
    print(f"Mapping table : {MAPPING_TABLE}")
    print(f"Company ID    : {DEMO_COMPANY_ID}")
    print(f"API URL       : {invoke}")
    print()

    kms   = KmsHmacClient(region_name=REGION)
    store = MappingStore(MAPPING_TABLE, region_name=REGION)

    print("Issuing certificate (creates KMS key + mapping row + HMAC tag)...")
    blob = issue_certificate(
        kms=kms,
        store=store,
        company_id=DEMO_COMPANY_ID,
        credibility_level=DEMO_LEVEL,
        lei=DEMO_LEI,
        has_reviewed_scoring_record=lambda _: True,
        validity_days=180,
    )

    cert_b64 = blob["certificate"]
    tag_b64  = blob["tag"]
    print(f"Certificate  : {cert_b64[:40]}...")
    print(f"Tag          : {tag_b64[:40]}...")
    print()
    print("=" * 60)
    print("DEMO CURL COMMANDS — run these in order")
    print("=" * 60)

    print_curl(
        "1. VALID CERTIFICATE — expect {\"valid\": true}",
        invoke, apikey, cert_b64, tag_b64,
    )
    print_curl(
        "2. TAMPERED (1 byte flipped) — expect {\"valid\": false}",
        invoke, apikey, flip_one_byte(cert_b64), tag_b64,
    )
    print_curl(
        "3. RATING UPGRADED to AAA (downgrade-fraud) — expect {\"valid\": false}",
        invoke, apikey, upgrade_rating(cert_b64), tag_b64,
    )
    print_curl(
        "4. TAG TAMPERED — expect {\"valid\": false}",
        invoke, apikey, cert_b64, flip_one_byte(tag_b64),
    )

    body = json.dumps({"certificate": cert_b64, "tag": tag_b64})
    print(f"\n--- 5. NO API KEY — expect 403 Forbidden ---")
    print(
        f'curl -s -X POST "{invoke}/v1/verify" \\\n'
        f'  -H "Content-Type: application/json" \\\n'
        f"  -d '{body}'"
    )

    root = Path(__file__).resolve().parent
    public_dir = root / "files_implemented" / "frontend" / "public"
    public_dir.mkdir(parents=True, exist_ok=True)

    zip_path = write_result_zip(root, cert_b64, tag_b64)
    cert_json = json.dumps({"certificate": cert_b64, "tag": tag_b64}, indent=2)

    public_zip = public_dir / "demo_result.zip"
    public_cert = public_dir / "demo_cert.json"
    public_zip.write_bytes(zip_path.read_bytes())
    public_cert.write_text(cert_json, encoding="utf-8")

    print()
    print("=" * 60)
    print("Bank view demo files:")
    print(f"  {zip_path.name}  — upload in Bank view (preferred)")
    print(f"  {public_cert.name} — load-demo button (under frontend/public/)")
    print(f"  Copied to {public_dir.relative_to(root)} for local Vite dev.")
    print("=" * 60)


if __name__ == "__main__":
    main()
