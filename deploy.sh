#!/usr/bin/env bash
#
# deploy.sh — turnkey deploy for the Credit Rating Certificate platform.
#
# One file you can run directly from the repo root:
#     bash deploy.sh
#
# It will:
#   1. Bootstrap .env (auto-detect AWS account id + your public IP; prompt for
#      the SES sender email if missing).
#   2. Deploy infra: storage → network → IAM (policy dry-run) → Cognito → workflow
#      Lambdas + routes → CORS → test users, then sync VITE_* + API key into .env.
#   3. Build + deploy the React frontend to CloudFront.
#   4. Seed a demo certificate (demo_seed.py) for the Bank "verify" demo.
#   5. Print the CloudFront URL, API URL, and test logins.
#
# Flags:
#   --with-waf        Attach the WAF Web ACL (~$5/mo; skipped by default).
#   --skip-frontend   Skip the frontend build + CloudFront deploy.
#   --skip-demo-seed  Skip demo_seed.py.
#   --env <name>      Environment suffix (default: dev).
#   --account <id>    Override AWS_ACCOUNT_ID.
#   --ip <cidr>       Override DEMO_ALLOWED_IP (your public IP/32).
#
# Requires: AWS CLI v2 (run `aws login --region us-east-1` first), Python 3,
# Node.js 18+ / npm (only if not --skip-frontend). Region is fixed at us-east-1.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

ENV="dev"
REGION="us-east-1"
WITH_WAF=0
SKIP_FRONTEND=0
SKIP_DEMO_SEED=0
ACCOUNT_ARG=""
IP_ARG=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --with-waf) WITH_WAF=1; shift;;
    --skip-frontend) SKIP_FRONTEND=1; shift;;
    --skip-demo-seed) SKIP_DEMO_SEED=1; shift;;
    --env) ENV="$2"; shift 2;;
    --account) ACCOUNT_ARG="$2"; shift 2;;
    --ip) IP_ARG="$2"; shift 2;;
    -h|--help) sed -n '2,28p' "$0"; exit 0;;
    *) echo "Unknown flag: $1 (try --help)"; exit 1;;
  esac
done

# ---- logging helpers ---------------------------------------------------------
C_YL=$'\033[33m'; C_CY=$'\033[36m'; C_GR=$'\033[32m'; C_RD=$'\033[31m'; C_0=$'\033[0m'
step() { echo "\n${C_CY}=== $1 ===${C_0}"; }
info() { echo "  $*"; }
warn() { echo "${C_YL}  [warn] $*${C_0}"; }
good() { echo "${C_GR}  $*${C_0}"; }
die()  { echo "${C_RD}  [error] $*${C_0}" >&2; exit 1; }
run()  { # run a command, abort the deploy on failure
  "$@"; local rc=$?; if [[ $rc -ne 0 ]]; then die "command failed (exit $rc): $*"; fi
}

# ---- .env helpers (pure python, UTF-8 no BOM) --------------------------------
env_get() { # env_get KEY -> prints value (empty if absent)
  python - "$1" <<'PY'
import sys, pathlib
key = sys.argv[1]; p = pathlib.Path(".env")
if p.exists():
    for ln in p.read_text(encoding="utf-8").splitlines():
        if ln.split("=", 1)[0].strip() == key:
            print(ln.split("=", 1)[1].strip()); break
PY
}
env_set() { # env_set KEY VALUE  (replace or append)
  python - "$1" "$2" <<'PY'
import sys, pathlib
key, val = sys.argv[1], sys.argv[2]; p = pathlib.Path(".env")
lines = p.read_text(encoding="utf-8").splitlines() if p.exists() else []
out, found = [], False
for ln in lines:
    if ln.split("=", 1)[0].strip() == key:
        out.append(f"{key}={val}"); found = True
    else:
        out.append(ln)
if not found:
    out.append(f"{key}={val}")
p.write_text("\n".join(out) + "\n", encoding="utf-8")
PY
}
sync_vite_from_state() {  # mirror fill_env_from_state.ps1 without PowerShell
  python - "$ENV" <<'PY'
import sys, json, pathlib
env = sys.argv[1]; root = pathlib.Path("."); envp = root / ".env"
def setkv(lines, key, val):
    out, found = [], False
    for ln in lines:
        if ln.split("=",1)[0].strip() == key: out.append(f"{key}={val}"); found=True
        else: out.append(ln)
    if not found: out.append(f"{key}={val}")
    return out
lines = envp.read_text(encoding="utf-8").splitlines() if envp.exists() else []
cog = root / f"cognito-state-{env}.json"
net = root / "network_implementation" / f"network-state-{env}.json"
if cog.exists():
    c = json.loads(cog.read_text())
    lines = setkv(lines, "VITE_COGNITO_USER_POOL_ID", c.get("pool_id", ""))
    lines = setkv(lines, "VITE_COGNITO_CLIENT_ID", c.get("client_id", ""))
if net.exists():
    n = json.loads(net.read_text())
    lines = setkv(lines, "VITE_API_URL", n.get("invoke_url", ""))
ak = ""
for ln in (envp.read_text(encoding="utf-8").splitlines() if envp.exists() else []):
    if ln.split("=",1)[0].strip() == "API_GATEWAY_API_KEY":
        ak = ln.split("=",1)[1].strip(); break
lines = setkv(lines, "VITE_API_KEY", ak)
lines = setkv(lines, "VITE_AWS_REGION", "us-east-1")
envp.write_text("\n".join(lines) + "\n", encoding="utf-8")
print("synced VITE_* + VITE_API_KEY into .env")
PY
}

# ---- preflight ---------------------------------------------------------------
step "Preflight checks"
command -v aws    >/dev/null || die "AWS CLI not found. Install v2 and run: aws login --region us-east-1"
command -v python >/dev/null || die "Python not found."
[[ $SKIP_FRONTEND -eq 1 ]] || { command -v npm >/dev/null || die "npm not found (install Node 18+ or pass --skip-frontend)."; }

CALLER=$(aws sts get-caller-identity --output json 2>/dev/null) \
  || die "AWS auth failed. Run: aws login --region us-east-1"
ACCOUNT_FROM_STS=$(python -c "import sys,json;print(json.loads(sys.argv[1])['Account'])" "$CALLER")
info "AWS auth OK — account $ACCOUNT_FROM_STS"

# ---- bootstrap .env ----------------------------------------------------------
step "Bootstrapping .env"
[[ -f .env ]] || { cp .env.example .env; info "created .env from .env.example"; }

ACCOUNT="${ACCOUNT_ARG:-$(env_get AWS_ACCOUNT_ID)}"
[[ -n "$ACCOUNT" ]] || ACCOUNT="$ACCOUNT_FROM_STS"
env_set AWS_ACCOUNT_ID "$ACCOUNT"

IP="${IP_ARG:-$(env_get DEMO_ALLOWED_IP)}"
if [[ -z "$IP" ]]; then
  DETECTED_IP=$(curl -fsS --max-time 5 https://ifconfig.me 2>/dev/null || true)
  if [[ -n "$DETECTED_IP" ]]; then
    IP="${DETECTED_IP}/32"
    info "detected public IP: $IP"
  fi
fi
[[ -n "$IP" ]] || die "DEMO_ALLOWED_IP not set and could not be auto-detected. Set it in .env (your public IP/32) or pass --ip."

SES_SENDER="$(env_get SES_SENDER)"
if [[ -z "$SES_SENDER" ]]; then
  if [[ -t 0 ]]; then
    read -rp "  Enter a SES-verified sender email (SES_SENDER): " SES_SENDER
  fi
  [[ -n "$SES_SENDER" ]] || die "SES_SENDER required. Verify an email in SES, then set SES_SENDER in .env."
  env_set SES_SENDER "$SES_SENDER"
fi
SES_OVERRIDE="$(env_get SES_OVERRIDE_RECIPIENT)"
[[ -n "$SES_OVERRIDE" ]] || { SES_OVERRIDE="$SES_SENDER"; env_set SES_OVERRIDE_RECIPIENT "$SES_OVERRIDE"; }
env_set DEMO_ALLOWED_IP "$IP"
env_set CREDIT_CERT_ENV "$ENV"
env_set AWS_DEFAULT_REGION "$REGION"

good ".env ready: account=$ACCOUNT  ip=$IP  sender=$SES_SENDER  env=$ENV"

# Kick off SES verification (idempotent) so the verification email is (re)sent.
aws ses verify-email-identity --email-address "$SES_SENDER" --region "$REGION" 2>/dev/null \
  && info "SES verification requested for $SES_SENDER — click the link in the inbox." \
  || warn "could not request SES verification (continue, but verify $SES_SENDER in the SES console)."

# ---- deploy infra ------------------------------------------------------------
step "1/8  Storage"
run python files_implemented/data_storage/provision_storage.py --env "$ENV" --account "$ACCOUNT"

step "2/8  Network (verify API + authorizer + usage plan)"
NET_ARGS=(network_implementation/provision_network.py --env "$ENV" --use-crypto --demo-allowed-ip "$IP")
if [[ $WITH_WAF -eq 1 ]]; then NET_ARGS+=(--with-waf); else info "(WAF skipped — pass --with-waf to enable)"; fi
run python "${NET_ARGS[@]}"
NETWORK_STATE="network_implementation/network-state-${ENV}.json"
[[ -f "$NETWORK_STATE" ]] || die "expected $NETWORK_STATE after network provision"
API_ID=$(python -c "import json;print(json.load(open('$NETWORK_STATE'))['api_id'])")
INVOKE_URL=$(python -c "import json;print(json.load(open('$NETWORK_STATE'))['invoke_url'])")
info "API id: $API_ID   invoke URL: $INVOKE_URL"

step "3/8  IAM (policy dry-run)"
( cd iam_implementation && python provision_iam.py --env "$ENV" --api-id "$API_ID" --account "$ACCOUNT" --dry-run ) \
  || warn "IAM dry-run returned non-zero — rendered/ may be partial (Lambda roles are created in step 5)."

step "4/8  Cognito (User Pool + 4 groups)"
run python files_implemented/frontend/provision_cognito.py --env "$ENV" --account "$ACCOUNT"
COG_STATE="cognito-state-${ENV}.json"
[[ -f "$COG_STATE" ]] || die "expected $COG_STATE after Cognito provision"
POOL_ID=$(python -c "import json;print(json.load(open('$COG_STATE'))['pool_id'])")
info "Pool id: $POOL_ID"

step "5/8  Workflow Lambdas + routes + Cognito authorizer"
run python provision_workflow.py --env "$ENV" --account "$ACCOUNT" --api-id "$API_ID" --cognito-pool-id "$POOL_ID"
run python enable_cors.py --api-id "$API_ID" --stage "$ENV"

step "6/8  Logging (CloudTrail + issue-Lambda alarm + mapping-write alerts + 90-day retention)"
# Runs after the Workflow Lambdas so their CloudWatch log groups exist for retention.
python files_implemented/logging/provision_logging.py --env "$ENV" --account "$ACCOUNT" \
  || warn "logging provisioning returned non-zero (run it manually after deploy)"

step "7/8  S3 bucket CORS (browser uploads/downloads)"
STORAGE_STATE="storage-state-${ENV}.json"
[[ -f "$STORAGE_STATE" ]] || die "expected $STORAGE_STATE after storage provision"
UPLOADS_BUCKET=$(python -c "import json;print(json.load(open('$STORAGE_STATE'))['uploads_bucket'])")
RESULTS_BUCKET=$(python -c "import json;print(json.load(open('$STORAGE_STATE'))['results_bucket'])")
run python scripts/apply_bucket_cors.py "$UPLOADS_BUCKET" "$RESULTS_BUCKET"

step "8/8  Test users (Demo123!)"
run python create_test_users.py --env "$ENV" --pool-id "$POOL_ID"

step "Syncing .env (VITE_* + API key)"
sync_vite_from_state
python scripts/fetch_api_key.py --env "$ENV" && sync_vite_from_state \
  || warn "fetch_api_key failed — set API_GATEWAY_API_KEY in .env from the API Gateway console, then re-run sync."

# ---- frontend ----------------------------------------------------------------
if [[ $SKIP_FRONTEND -eq 1 ]]; then
  warn "--skip-frontend: leaving frontend deploy to you (see DEPLOY.md §7)."
else
  step "Frontend — build + deploy to CloudFront"
  WEB_BUCKET="credit-cert-web-${ENV}-${ACCOUNT}"
  ( cd files_implemented/frontend && { [[ -d node_modules ]] || npm install; } && npm run build ) \
    || die "frontend build failed"
  run aws s3 sync files_implemented/frontend/dist "s3://${WEB_BUCKET}/" --delete
  run python network_implementation/provision_cloudfront.py --env "$ENV" --account "$ACCOUNT"
fi

# ---- demo cert ---------------------------------------------------------------
if [[ $SKIP_DEMO_SEED -eq 1 ]]; then
  warn "--skip-demo-seed: no demo certificate seeded."
else
  step "Seeding demo certificate (demo_seed.py)"
  python demo_seed.py || warn "demo_seed failed — run it manually after confirming API_GATEWAY_API_KEY in .env."
fi

# Re-run logging provisioning so 90-day retention is applied to Lambda log
# groups created during the workflow/demo invocations, then verify the controls.
# `|| warn` (not `run`/`die`) so a not-yet-confirmed SNS subscription doesn't
# abort the deploy (mirrors how the SES verification link is tolerated above).
python files_implemented/logging/provision_logging.py --env "$ENV" --account "$ACCOUNT" >/dev/null \
  && info "re-applied 90-day log retention to Lambda log groups created during deploy"
python files_implemented/logging/audit_logging.py --env "$ENV" --account "$ACCOUNT" \
  || warn "logging audit reported failures (a PendingConfirmation SNS subscription is expected until you click the link)"

# ---- summary + smoke test ----------------------------------------------------
step "Done"
echo "${C_GR}Deploy complete.${C_0}"
echo "  Frontend URL : see the CloudFront URL printed by provision_cloudfront.py above"
echo "  API URL      : $INVOKE_URL"
echo "  Test logins  : sme/employee/reviewer/bank @test.com  (password: Demo123!)"
echo "  .env now has : API_GATEWAY_API_KEY, VITE_API_URL, VITE_API_KEY, VITE_COGNITO_*"
HEALTH=$(curl -fsS --max-time 10 "${INVOKE_URL}/v1/health" 2>/dev/null || true)
[[ -n "$HEALTH" ]] && good "health check: $HEALTH" || warn "health check failed — open $INVOKE_URL/v1/health in a browser."
echo "${C_YL}Remember: click the SES verification link for $SES_SENDER or notify emails won't deliver.${C_0}"
