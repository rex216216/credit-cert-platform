"""
CI/CD pipeline script..

Usage:
    python ci_pipeline.py --static-only
    python ci_pipeline.py --env dev --account <account-id> --api-id <api-id>
    python ci_pipeline.py --audit-from-state --env dev
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run(cmd: list, cwd: Path) -> int:
    print(f"\n$ {' '.join(cmd)}")
    result = subprocess.run(cmd, cwd=cwd)
    return result.returncode


def static_steps():
    crypto_dir = ROOT / "files_implemented" / "crypto_core"
    return [
        (["python", "-m", "pytest", "test_service.py", "test_kms_client.py", "-v"],
         crypto_dir),
        (["python", "-m", "pytest", "tests/test_policies.py", "-v"],
         ROOT / "iam_implementation"),
        (["python", "-m", "pytest", "tests/test_handlers.py", "-v"],
         ROOT / "network_implementation"),
        # Logging layer builders (no AWS): bucket policy, event selectors,
        # EventBridge patterns, SNS topic policy + idempotent merge.
        (["python", "-m", "pytest", "tests/test_logging.py", "-v"],
         ROOT / "files_implemented" / "logging"),
    ]


def audit_steps(env: str, account: str, api_id: str, region: str):
    return [
        (["python", "audit_storage.py", "--env", env, "--account", account, "--region", region],
         ROOT / "files_implemented/data_storage"),
        (["python", "audit_iam.py", "--env", env,
          "--account", account, "--region", region],
         ROOT / "iam_implementation"),
        (["python", "audit_network.py", "--env", env, "--region", region],
         ROOT / "network_implementation"),
        # Logging/monitoring layer (CloudTrail, EventBridge->SNS, retention).
        (["python", "audit_logging.py", "--env", env, "--account", account, "--region", region],
         ROOT / "files_implemented" / "logging"),
    ]


def _load_state(path: Path, key: str) -> str | None:
    if not path.exists():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    val = data.get(key)
    return str(val) if val else None


def _resolve_from_state(env: str) -> tuple[str | None, str | None]:
    account = _load_state(ROOT / f"storage-state-{env}.json", "account_id")
    api_id = _load_state(ROOT / "network_implementation" / f"network-state-{env}.json", "api_id")
    return account, api_id


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--static-only", action="store_true",
                        help="Run unit tests only (no AWS credentials needed)")
    parser.add_argument("--audit-from-state", action="store_true",
                        help="Load --account and --api-id from storage/network state files")
    parser.add_argument("--env", default="dev")
    parser.add_argument("--account", default=None)
    parser.add_argument("--api-id", default=None)
    parser.add_argument("--region", default="us-east-1")
    args = parser.parse_args()

    steps = list(static_steps())
    if not args.static_only:
        account, api_id = args.account, args.api_id
        if args.audit_from_state:
            st_account, st_api = _resolve_from_state(args.env)
            account = account or st_account
            api_id = api_id or st_api
        if not account or not api_id:
            print("Audit mode requires --account and --api-id, or --audit-from-state with state files present")
            return 1
        steps.extend(audit_steps(args.env, account, api_id, args.region))

    failed = []
    for cmd, cwd in steps:
        rc = run(cmd, cwd)
        if rc != 0:
            failed.append(" ".join(cmd))

    print(f"\n{'='*50}")
    if failed:
        print(f"FAILED ({len(failed)}/{len(steps)} steps):")
        for f in failed:
            print(f"  - {f}")
        return 1

    print(f"ALL {len(steps)} steps passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
