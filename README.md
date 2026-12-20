# Cross-Border SME Trade Credit Endorsement Platform

A serverless **trust authority on AWS** that issues tamper-evident **Credit Rating Certificates** to cross-border SMEs.

SMEs upload trade documents → Employees score them → Reviewers approve and trigger certificate issuance → Banks verify certificates through a dedicated, rate-limited API. Certificates are HMAC-SHA-256 tags over an opaque base64-wrapped payload, signed with a per-company key held in AWS KMS. Re-issuing a certificate rotates the key, which invalidates the previous certificate automatically — one mechanism delivers expiry, revocation, replacement, and downgrade-fraud protection.

---

## Highlights

- **Cryptographic integrity with AWS KMS** — one `HMAC_256` key per company (`k` never leaves KMS); `kms:GenerateMac` for issuance, `kms:VerifyMac` for verification.
- **One valid certificate per company** — re-issuance rotates the key (`create new key → activate new mapping → disable old key`), so old certificates die automatically.
- **Separation of duties enforced in depth** — only the Issue Lambda can call `kms:GenerateMac`; only the Verify Lambda can call `kms:VerifyMac`; only the Expiry Lambda can revoke keys. IAM policies are verified with `iam:SimulatePrincipalPolicy`.
- **Least-privilege IAM** — 17 roles (5 human + 12 Lambda execution roles), including per-company SME data isolation via `${aws:PrincipalTag/company_id}` and an explicit `Deny kms:GenerateMac` on Admin/Reviewer/Staff.
- **Defense-in-depth bank verification** — API Gateway API key + usage-plan throttling + REQUEST Lambda authorizer (source-IP allowlist, optional mTLS subject check) → opaque `{"valid": true|false}` response. Failed verifications never mutate state.
- **Privacy by design** — uploaded trade PDFs are purged on final approval/rejection; Result ZIPs expire after 48 hours (S3 lifecycle + 48-hour presigned URL); no long-term certificate store.
- **Observability & audit trail** — CloudTrail (management + DynamoDB/S3/Lambda data events + Insights), EventBridge → SNS mapping-write alerts, CloudWatch alarm on the sole `GenerateMac` caller, metric filters/security alarms, and 90-day log retention.
- **Provision + audit scripts** — PASS/FAIL audit scripts for storage, IAM, network, and logging (`audit_*.py`) plus **88 offline unit tests** runnable with no AWS credentials.
- **One-command deploy** — `deploy.sh` (bash) and `deploy.ps1` (Windows) bootstrap `.env`, provision the stack, build/deploy the React frontend to CloudFront, and seed a demo certificate.

---

## How it works

```
SME (Cognito) ──► create application → upload PDFs (presigned S3 URL) → submit
      │
      ▼
Employee ──► reads PDFs via presigned links → writes scoring record (SCORE / REJECT)
      │
      ▼
Reviewer ──► APPROVED / NEEDS_REVISION / REJECTED
      │ APPROVED (async fan-out)
      ├─► result_handler ──► issue_handler (kms:GenerateMac)
      │                        └─► Result.json (LEI + certificate) + Result.txt (tag)
      │                        └─► Result ZIP → 48h presigned URL → SES email
      └─► purge_handler ──► deletes uploaded PDFs
      │
      ▼
Bank ──► POST /v1/verify {certificate, tag} ──► verify Lambda ──► KMS VerifyMac
```

Application state machine: `DRAFT → EMPLOYEE_REVIEW → REVIEWER_REVIEW → APPROVED / DRAFT (needs revision) / REJECTED` (plus `ISSUANCE_FAILED` on async issuance failure).

### Verification artifact

- **`Result.json`** — public data (`lei`, `credibility_level`, `issued_at`, `application_id`) and the opaque base64 `certificate`. No internal `company_id` and no tag.
- **`Result.txt`** — the HMAC tag only.
- **`POST /v1/verify`** — bank submits `{"certificate": "<base64>", "tag": "<base64>"}`; service decodes, checks expiry, looks up the company's active key in DynamoDB, and verifies the tag with KMS.

---

## Architecture at a glance

```
Browser (React + Amplify, CloudFront-hosted SPA)
   │  Cognito JWT — cognito:groups drives which view renders
   ▼
API Gateway ──┬─ COGNITO_USER_POOLS authorizer  (workflow routes)
              └─ REQUEST authorizer: API key + IP allowlist  (POST /v1/verify)
   │
   ├─ /v1/applications, /v1/upload, /v1/documents, /v1/scoring, /v1/apply,
   │  /v1/employee/score, /v1/reviewer/decide   → workflow Lambdas
   └─ /v1/verify   → verify Lambda (crypto_core, KMS VerifyMac)
        │
        ▼
   DynamoDB: applications (state machine) · mapping (company_id → keyId) · banks (registry)
   S3: uploads · scoring · results (48h lifecycle) · bank · web (SPA)
   KMS: one HMAC key per company (alias/credit-cert-{company_id})
```

On Reviewer `APPROVED`: `reviewer_handler` → (async) `result_handler` → (sync) `issue_handler` (the only Lambda with `kms:GenerateMac`) → Result ZIP + 48h presigned URL → `notify_handler`; in parallel `purge_handler` deletes uploads. A daily EventBridge schedule drives `expiry_lambda` to disable and schedule deletion of expired keys.

More detail: [`architecture/architecture.mmd`](architecture/architecture.mmd) and [`architecture/template.yaml`](architecture/template.yaml) (diagram-only SAM template matching the provisioned resources).

---

## AWS services & stack

| Layer | Technology |
|-------|------------|
| **Frontend** | React 18, Vite, AWS Amplify v6 (`@aws-amplify/ui-react` Authenticator), JSZip |
| **Auth** | Amazon Cognito User Pool + 4 groups (`SME`, `Employee`, `Reviewer`, `Bank`) |
| **API & compute** | API Gateway REST API (2 authorizers), AWS Lambda (Python 3.12, 12 functions) |
| **Crypto** | AWS KMS HMAC_256 keys (`GenerateMac` / `VerifyMac`) |
| **Data** | DynamoDB (`applications`, `mapping`, `banks`), S3 (`uploads`, `scoring`, `results`, `bank`, `web`) |
| **Integration** | EventBridge (daily expiry schedule), Amazon SES (notifications), SNS (security alerts) |
| **Edge & monitoring** | CloudFront + OAC, optional WAF/VPC, CloudTrail, CloudWatch alarms/metric filters/log retention |
| **Provisioning** | Python + boto3 scripts (idempotent), IAM policy JSON, GitHub Actions CI |

### API endpoints

| Method | Path | Caller | Purpose |
|--------|------|--------|---------|
| `POST` | `/v1/applications` | SME | Create a DRAFT application |
| `GET` | `/v1/applications/status` | SME / Employee / Reviewer | List applications filtered by role |
| `PUT` | `/v1/upload` | SME | Get presigned upload URL (DRAFT only) |
| `DELETE` | `/v1/upload` | SME | Delete a draft upload |
| `GET` | `/v1/documents` | SME / Employee / Reviewer | List PDFs with presigned download links |
| `GET` | `/v1/scoring` | Employee / Reviewer | Read employee scoring record |
| `POST` | `/v1/apply` | SME | Submit application (`DRAFT → EMPLOYEE_REVIEW`) |
| `POST` | `/v1/employee/score` | Employee | Submit SCORE or REJECT recommendation |
| `POST` | `/v1/reviewer/decide` | Reviewer | Final decision (`APPROVED` / `NEEDS_REVISION` / `REJECTED`) |
| `POST` | `/v1/verify` | Bank (API key + IP allowlist) | Verify `{certificate, tag}` |
| `GET` | `/v1/health` | Public | Health/smoke check |

---

## Documentation

| Document | Purpose |
|----------|---------|
| [`DESIGN.md`](DESIGN.md) | **Source of truth** — system design, roles & separation of duties, crypto scheme, security decisions, network/threat model, accepted limitations. |
| [`ROLES.md`](ROLES.md) | The 17 IAM roles — what each does, when it is used, and why it matters. |
| [`DEPLOY.md`](DEPLOY.md) | AWS auth, `.env`, full deploy order, frontend/CloudFront, test users, troubleshooting. |
| [`DEMO.md`](DEMO.md) | Live 4-role demo script + tamper demo. |
| [`files_implemented/crypto_core/README.md`](files_implemented/crypto_core/README.md) | Certificate format, KMS client, mapping store, issuance/verification logic and attack tests. |
| [`files_implemented/data_storage/README.md`](files_implemented/data_storage/README.md) | S3/DynamoDB storage provisioning and audit controls. |
| [`files_implemented/logging/README.md`](files_implemented/logging/README.md) | CloudTrail, CloudWatch alarms, EventBridge alerts, log retention. |
| [`iam_implementation/README.md`](iam_implementation/README.md) | IAM role/policy layout and boundary audit. |
| [`network_implementation/README.md`](network_implementation/README.md) | Verify API, authorizer, WAF, VPC, CloudFront, mTLS scaffold. |

---

## Quick start

**Prerequisites:** AWS CLI v2 signed in (`aws login --region us-east-1`), Python 3.10+, Node.js 18+ (for frontend).

```bash
# 1. AWS auth (one-time per machine) — see DEPLOY.md
aws configure set region us-east-1
aws login --region us-east-1
aws sts get-caller-identity

# 2. Local .env (copy .env.example, fill AWS_ACCOUNT_ID / DEMO_ALLOWED_IP / SES_SENDER / SES_OVERRIDE_RECIPIENT)
cp .env.example .env

# 3. Local tests (no AWS) — expect 88 PASS
pip install -r requirements.txt
python ci_pipeline.py --static-only

# 4. Deploy (storage → network → IAM → Cognito → workflow → logging → CORS → users → frontend → CloudFront)
bash deploy.sh
# Windows alternative: powershell -ExecutionPolicy Bypass -File deploy.ps1
```

Open the CloudFront URL the deploy script prints. Test logins (password `Demo123!`):

| Role | Username | Cognito group |
|------|----------|---------------|
| SME | `sme@test.com` | `SME` |
| Employee | `employee@test.com` | `Employee` |
| Reviewer | `reviewer@test.com` | `Reviewer` |
| Bank | `bank@test.com` | `Bank` |

Optional deploy flags: `--with-waf` (WAF Web ACL), `--skip-frontend`, `--skip-demo-seed`, `--env <name>`, `--ip <cidr>`.

---

## Testing & audits

**Offline unit tests (no AWS credentials)** — `python ci_pipeline.py --static-only`:

- 18 crypto-core tests (tamper detection, key rotation, nonce/replay protection, malformed input, issuance guard)
- 39 IAM static policy tests (least-privilege boundaries, GenerateMac/VerifyMac isolation, SME prefix scoping)
- 12 network handler tests (authorizer IP/mTLS/GSI paths, opaque verify responses)
- 19 logging config tests (CloudTrail selectors, SNS policy merge, alarms, metric filters)

**Live AWS audits (PASS/FAIL, exit non-zero on failure):**

```bash
python files_implemented/data_storage/audit_storage.py --env dev
python iam_implementation/audit_iam.py --env dev --account <AWS_ACCOUNT_ID>
python network_implementation/audit_network.py --env dev
python files_implemented/logging/audit_logging.py --env dev --account <AWS_ACCOUNT_ID>
```

---

## Repository layout

| Path | Purpose |
|------|---------|
| `files_implemented/crypto_core/` | Certificate issuance/verification, KMS client, mapping store, rotation, expiry Lambda |
| `files_implemented/lambdas/` | 9 workflow Lambda handlers (`applications`, `upload`, `apply`, `employee`, `reviewer`, `result`, `issue`, `purge`, `notify`) + `auth_utils` |
| `files_implemented/frontend/` | React + Amplify SPA (`src/`) + Cognito provisioning script |
| `files_implemented/data_storage/` | S3 buckets + DynamoDB tables provisioning and audit |
| `files_implemented/logging/` | CloudTrail, CloudWatch alarms, EventBridge mapping-write alerts, 90-day log retention |
| `iam_implementation/` | 17 IAM role/policy JSON definitions, provisioning, and boundary audit |
| `network_implementation/` | Verify API, bank authorizer, WAF, VPC, CloudFront, mTLS scaffold + handler tests |
| `architecture/` | Architecture diagram (`architecture.mmd`) + diagram-only SAM template (`template.yaml`) |
| `provision_workflow.py` | Deploys workflow Lambdas, per-handler IAM roles, routes, and Cognito authorizer |
| `deploy.sh` / `deploy.ps1` | One-command end-to-end deploy scripts (bash / Windows) |
| `scripts/` | Deploy helpers (env sync, API key fetch, bucket CORS, Windows infra orchestrator) |
| `enable_cors.py`, `create_test_users.py`, `demo_seed.py`, `cleanup.py` | Post-deploy setup and demo helpers |
| `.github/workflows/ci.yml` | GitHub Actions CI running the static test suite |

---

## Security notes (demo limitations)

This is a working demo, not production-hardened software. Known tradeoffs are documented in [`DESIGN.md`](DESIGN.md) §9, including:

- Cognito **ID tokens** sent as Bearer with Amplify's default `localStorage` token storage (production should use access tokens + in-memory/session storage).
- Bank API key is bundled into the frontend build (`VITE_API_KEY`) for the browser-based demo Bank UI; production banks call server-to-server.
- `/v1/verify` CORS is `*` for the demo UI.
- **mTLS is scaffolded, not deployed** (requires custom domain + ACM); the demo uses API key + IP allowlist.
- Optional VPC is single-AZ; `ISSUANCE_FAILED` recovery is manual (no SQS DLQ on async fan-out).
- KMS data events are not available on the legacy CloudTrail trail; the H-2 control is a CloudWatch alarm on the sole issue Lambda (`credit-cert-issue-{env}`).

No real credentials, account IDs, or AWS resources are committed in this repository. See [`DEPLOY.md`](DEPLOY.md) for creating your own `.env` and deploying to your account.

---

## Cost

~**$5–10** for a 2-week demo (see [`DEPLOY.md`](DEPLOY.md) §9). WAF and the VPC NAT gateway are the main avoidable costs (`deploy.sh` skips WAF by default; pass `--with-waf` to enable).
