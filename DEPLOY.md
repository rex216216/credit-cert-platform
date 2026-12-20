# Deployment Guide

Each person uses their own AWS account and their own local `.env`. Never commit `.env` or `*-state-*.json` to git.

For architecture details see [`DESIGN.md`](DESIGN.md). For the live demo see [`DEMO.md`](DEMO.md).

---

## 1. AWS authentication (one-time per machine)

Each operator uses their own AWS account authenticated via the AWS CLI `aws login` browser flow. Credentials cache locally (valid 12h, renewable up to 90 days without re-auth). **boto3 picks them up automatically — no `AWS_*` entries are needed in `.env`.**

Install AWS CLI v2:
- **Windows (PowerShell):** `irm 'https://awscli.amazonaws.com/v2/install.ps1' | iex`
- **macOS / Linux:** `curl -fsSL 'https://awscli.amazonaws.com/v2/install.sh' | bash && export PATH="$HOME/.local/bin:$PATH"`

Sign in and verify:
```bash
aws configure set region us-east-1
aws login --region us-east-1     # opens a browser
aws sts get-caller-identity      # prints Account / Arn / UserId
```
When credentials expire, re-run `aws login --region us-east-1`. You do **not** need to re-deploy unless you tear down resources.

> **Note:** Long-lived IAM access keys in `.env` also work if you prefer them over `aws login`.

## 2. Install dependencies

```bash
pip install -r requirements.txt      # boto3, pytest, python-dotenv
# Node.js 18+ for the frontend — https://nodejs.org/
```

## 3. Create your local `.env`

```powershell
copy .env.example .env
```
Open `.env` in VS Code (**UTF-8, no BOM** — Notepad saves BOM/UTF-16, which breaks Vite and the AWS CLI). Fill in:

| Variable | Where to get it |
|----------|-----------------|
| `AWS_ACCOUNT_ID` | `aws sts get-caller-identity` → `Account` (12 digits) |
| `DEMO_ALLOWED_IP` | Your public IP + `/32` from https://ifconfig.me |
| `SES_SENDER` | An email you own, verified in SES (see §4) |
| `SES_OVERRIDE_RECIPIENT` | Same address as `SES_SENDER` for testing |

Leave these blank (auto-filled by deploy): `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN` (boto3 reads the CLI cache), `API_GATEWAY_API_KEY` (`scripts/fetch_api_key.py`), `VITE_*` (`scripts/fill_env_from_state.ps1`).

## 4. Verify your SES sender address (required for email)

SES starts in **sandbox mode** — only verified addresses can send/receive. Console → SES → Verified identities → Create identity → Email address → click the link AWS emails you. Or:
```bash
aws ses verify-email-identity --email-address your@email.com
```
`notify_handler` uses `SES_SENDER` as the From address; if `SES_OVERRIDE_RECIPIENT` is set, all notifications redirect to that single inbox (useful when test-user addresses aren't verified). The deploy now **warns loudly** if `SES_SENDER` is unset rather than silently defaulting to an unverified address.

## 5. Verify local install (no AWS)

```powershell
python ci_pipeline.py --static-only
```
Expected: **88 PASS** (18 crypto + 39 IAM + 12 network + 19 logging).

## 6. Deploy to AWS

### Recommended: one-shot

```bash
bash deploy.sh
```

Windows alternative:

```powershell
powershell -ExecutionPolicy Bypass -File deploy.ps1
```

Both scripts bootstrap `.env`, deploy infra (storage → network → IAM → Cognito → workflow → CORS → users), build and publish the frontend, and seed a demo certificate. Pass `--with-waf` / `-WithWaf` to enable WAF (~$5/mo).

Infra-only on Windows (no frontend):

```powershell
powershell -ExecutionPolicy Bypass -File scripts/deploy_infra.ps1 -SkipWaf
```

### Manual deploy (individual steps)
```bash
# 1. Storage — 5 S3 buckets + 2 DynamoDB tables (applications, mapping)
cd files_implemented/data_storage
python provision_storage.py --env dev --account <ACCOUNT_ID>
python audit_storage.py --env dev

# 2. Network — verify/authorizer Lambdas, REST API, usage plan, API key, (optional WAF)
cd ../../network_implementation
python provision_network.py --env dev --use-crypto \
  --demo-allowed-ip YOUR.PUBLIC.IP/32
# Role flags are optional — omitted here so the script auto-creates minimal
# Lambda execution roles (credit-cert-verify-role-dev / credit-cert-authorizer-role-dev).
# Pass --verify-role-arn / --authorizer-role-arn only to reuse an existing role.
# (add --with-waf to enable the Web ACL; add --with-vpc for the VPC layer)
python audit_network.py --env dev

# 3. IAM — 17 least-privilege roles (policy dry-run with --dry-run, or deploy for real)
cd ../iam_implementation
python provision_iam.py --env dev --account <ACCOUNT_ID> [--dry-run]
python audit_iam.py --env dev --account <ACCOUNT_ID>     # real iam:SimulatePrincipalPolicy

# 4. Cognito — User Pool + App Client + 4 groups (SME, Employee, Reviewer, Bank)
cd ../files_implemented/frontend
python provision_cognito.py --env dev --account <ACCOUNT_ID>

# 5. Workflow Lambdas + routes + Cognito authorizer + EventBridge expiry schedule
cd ../..
python provision_workflow.py --env dev --account <ACCOUNT_ID> \
    --api-id <API_ID> --cognito-pool-id <POOL_ID>
# --role-arn is optional: omit it so each workflow Lambda gets its own
# least-privilege role (auto-created). Pass a single shared role ARN only when
# custom roles cannot be created in your account.
python enable_cors.py --api-id <API_ID> --stage dev       # run after every provision_workflow

# 6. Logging / monitoring — CloudTrail, CloudWatch alarms, SNS, 90-day retention
cd ../..
python files_implemented/logging/provision_logging.py --env dev --account <ACCOUNT_ID>
python files_implemented/logging/audit_logging.py --env dev --account <ACCOUNT_ID>

# 7. S3 bucket CORS (browser uploads/downloads)
python scripts/apply_bucket_cors.py <uploads_bucket> <results_bucket>

# 8. Test users
python create_test_users.py
```

## 7. Deploy the frontend to CloudFront

```powershell
cd files_implemented/frontend
npm install
npm run build
aws s3 sync ./dist s3://credit-cert-web-dev-<AWS_ACCOUNT_ID>/ --delete
cd ../..
python network_implementation/provision_cloudfront.py --env dev --account <AWS_ACCOUNT_ID>
```
The script prints the CloudFront URL (e.g. `https://d???????.cloudfront.net`). `index.html` is served with `Cache-Control: no-cache, must-revalidate`, so re-deploys don't require a hard refresh.

Vite reads `VITE_*` from the **project-root** `.env` only (`vite.config.js` sets `envDir: "../.."`). Do **not** create `files_implemented/frontend/.env`. Root `.env` must be UTF-8 without BOM; restart `npm run dev` after editing it.

## 8. Test users

Created by `create_test_users.py` (reads the pool id from `cognito-state-dev.json`). All passwords `Demo123!`. `custom:company_id` is set to `DEMO-C001` on `sme@test.com`.

| Role | Username | Cognito group |
|------|----------|---------------|
| SME | sme@test.com | SME |
| Employee | employee@test.com | Employee |
| Reviewer | reviewer@test.com | Reviewer |
| Bank | bank@test.com | Bank |

## 9. Cost

~**$5–10** for a 2-week demo. Main levers: the WAF (~$5/mo, skip with `-SkipWaf`) and the VPC NAT gateway (skip `--with-vpc`). Lambda/DynamoDB/S3 are free-tier at demo scale.

## 10. Bank IP allowlist

The verify endpoint enforces a per-bank IP allowlist read live from the registry. To add another allowed IP:
```python
import boto3
from project_env import load_project_env; load_project_env()
ddb = boto3.resource('dynamodb', region_name='us-east-1')
ddb.Table('credit-cert-banks-dev').update_item(
    Key={'bank_id': 'BANK-DEMO-01'},
    UpdateExpression='SET allowed_source_ips = :ips',
    ExpressionAttributeValues={':ips': ['your.ip/32', 'friend.ip/32']},
)
```
No Lambda redeploy needed (the authorizer reads the registry on every request).

## 11. Troubleshooting

| Problem | Fix |
|---------|-----|
| Login fails | Re-run `python create_test_users.py`; confirm Cognito pool/client IDs in `.env` |
| `Failed to fetch dynamically imported module` | Hard refresh (`Ctrl+Shift+R`); invalidate CloudFront `/*` if persistent |
| SME upload does nothing | Select a **DRAFT** application before Upload |
| Stuck on "Generating certificate…" | Check CloudWatch logs for `credit-cert-result-dev` and `credit-cert-issue-dev` |
| Bank verify 403 | `DEMO_ALLOWED_IP` must match your egress IP; for extra IPs update the bank registry (§10) |
| Bank verify 403 / missing API key | `python scripts/fetch_api_key.py` then `scripts/fill_env_from_state.ps1` |
| Email not arriving | Verify sender + recipient in SES Console (sandbox); or set `SES_OVERRIDE_RECIPIENT` |
| `'vite' is not recognized` | `npm install` in `files_implemented/frontend` |
| `Missing Dependency: botocore[crt]` | `pip install botocore[crt]`, or use long-lived IAM keys in `.env` |

## 12. Before pushing to GitHub

Never commit `.env`, `*-state-*.json`, API keys, or PEM files. `.gitignore` excludes these by default — run `git status` and confirm no secret files are staged before pushing.

To clear demo data without deleting AWS resources: `python cleanup.py`. To tear down infrastructure, delete stacks/resources in the AWS Console.
