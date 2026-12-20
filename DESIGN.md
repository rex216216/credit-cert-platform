# Design & Security Document

This is the **source of truth** for what the Credit Rating Certificate system is and why it is built this way. It consolidates the original security spec and the network/perimeter design into one document. For *how* to deploy, see [`DEPLOY.md`](DEPLOY.md); for the demo, see [`DEMO.md`](DEMO.md).

---

## 1. What the system does

We run a trust authority that issues **Credit Rating Certificates**.

1. A **User (SME)** registers, uploads trade documents (PDFs), and submits an application.
2. The system **locks** the application — the User can no longer upload or delete files.
3. An **Employee** reviews the uploaded PDFs (read-only) and either assigns a credibility level **or** recommends rejection with a reason.
4. A **Reviewer** audits the Employee's recommendation and makes the final call:
   - **Approve** → the system issues a signed certificate (KMS `GenerateMac`), purges the uploaded files, generates a Result ZIP, and emails the User a "log in to download" notification.
   - **Needs revision** → re-opens the User's upload access (files kept) and emails the User to resubmit.
   - **Reject** → purges uploaded files and emails the User the rejection.
5. The **User** downloads the Result ZIP via a time-limited presigned S3 link.
6. The **Bank** submits the certificate to the verify API; the system confirms it is authentic, unaltered, and still valid (KMS `VerifyMac`).

**Key privacy property:** trade documents and certificates are **not** stored long-term. Uploaded PDFs are purged on final approval/rejection. Result ZIPs expire (48h S3 lifecycle + 48h presigned URL). A storage leak exposes no business data.

**Core security thesis:** HMAC-SHA-256 over an opaque base64-wrapped certificate, key `k` held in KMS (never leaves it). Re-issuing rotates `k`, killing the previous cert automatically — one mechanism gives expiry, revocation, replacement, and downgrade-fraud protection.

---

## 2. Roles and permission boundaries

| Role | What they can do | Core constraint |
|------|------------------|-----------------|
| **User (SME)** | Upload/delete docs (own prefix) before Apply; view own status; download own Result ZIP | **Data isolation** — IAM `Condition` restricts each User to its own `{company_id}/` prefix; locked after Apply |
| **Employee** | Read uploaded docs; write scoring record; submit score/reject | **PoLP** — read-only on documents; never deletes; no KMS; no mapping write |
| **Reviewer** | Read scoring records (assigned companies); approve/revise/reject | **Separation of duties** — approval triggers `kms:GenerateMac`; Employee scores, Reviewer issues |
| **Bank** | Submit Result file to verify API | **Read-only** — never sees raw documents or the mapping table |
| **Admin** | Manage resources; view audit logs | **Separation of duties** — must **NOT** hold `kms:GenerateMac` |
| **Verify Lambda** | `kms:VerifyMac`, `dynamodb:GetItem` on mapping | GenerateMac, key mgmt, mapping write, S3 |
| **Issue Lambda** | `GenerateMac`, `CreateKey`, `DisableKey`, S3 read, mapping **write** | delete documents |
| **Expiry Lambda** | `DisableKey`, mapping scan/update | GenerateMac, CreateKey |
| **Authorizer Lambda** | bank-registry read only | all KMS and S3 |
| **Result Lambda** | invoke Issue Lambda, read uploads/scoring, write results, update applications | s3:DeleteObject, mapping write, VerifyMac |
| **Purge Lambda** | `s3:DeleteObject` on uploads only | KMS, mapping write, results write |
| **Notify Lambda** | SES SendEmail only | KMS, S3, DynamoDB write |

**KMS action → allowed principal:**

| Action | KMS call | Allowed principal |
|--------|----------|-------------------|
| Issue certificate | `kms:GenerateMac` | Issue Lambda **only** (triggered by Reviewer approval) |
| Verify certificate | `kms:VerifyMac` | Verify Lambda **only** |
| Expire / revoke | `kms:DisableKey` | Expiry Lambda (and Issue during rotation) **only** |
| (forbidden) | `kms:GenerateMac` | Admin, Employee, Reviewer must **not** have it |

CloudTrail logs management events plus DynamoDB/S3/Lambda data events on project resources; mapping-table writes also trigger EventBridge → SNS. Every `GenerateMac` is detected via a CloudWatch alarm on the sole issue Lambda (see §9 — KMS data events are not on the legacy trail).

> For a per-role reference — what each of the 17 roles does, when it is used, and why it matters — see [`ROLES.md`](ROLES.md).

### How separation of duties is enforced (defense in depth)

1. **IAM** — 17 least-privilege roles (5 human + 12 Lambda). `kms:GenerateMac` appears in exactly one policy (`issue_lambda_policy`, scoped to keys tagged `project=credit-cert`); `kms:VerifyMac` in exactly one (`verify_lambda_policy`). Mapping-table write is locked to the Issue Lambda. `iam_implementation/audit_iam.py` proves the boundaries with real `iam:SimulatePrincipalPolicy`.
2. **Application** — every handler re-checks `cognito:groups` (`auth_utils.parse_groups`); `issue_handler` re-verifies APPROVED status + a *reviewed* scoring record before issuing.
3. **Frontend** — the Reviewer UI disables Approve when no scoring record exists.

---

## 3. Application state machine

```
DRAFT → EMPLOYEE_REVIEW → REVIEWER_REVIEW → APPROVED
                                        → DRAFT          (needs revision)
                                        → REJECTED
```

`LOCKED` and `NEEDS_REVISION` are collapsed in the deployed demo (state is enforced by DynamoDB `ConditionExpression` guards rather than Step Functions): `apply_handler` goes DRAFT→EMPLOYEE_REVIEW directly, and a revision decision returns the app to DRAFT with the feedback in `reviewer_notes`. Every endpoint checks the current state before acting; a mismatched state returns 409.

---

## 4. Core cryptographic design

- Each company has **one secret key `k`** at a time, held inside AWS KMS (an HMAC key; `k` never leaves KMS).
- Only **one certificate is valid per company at a time**.
- **HMAC, not encryption.** The tag authenticates integrity + authenticity; it is not about confidentiality.
  - Issue: `tag = HMAC_k(certificate_bytes)`
  - Verify: recompute `HMAC_k(certificate_bytes)` and compare to the submitted tag.
- **Constant-time comparison** — delegated to KMS `VerifyMac` (constant-time server-side). The code never uses `==` on MACs.
- **Identifying fields live inside the certificate** so the HMAC covers them and the verifier knows which company's `k` to use: `companyID`, `credibilityLevel`, `issueDate`, `expiryDate`, and a random 128-bit nonce.

### The six adopted security decisions (do not deviate)

1. **Random 128-bit nonce in every certificate.** Without it the fields are guessable (known companyID, dates to within days, a handful of levels), so a stolen tag could be matched by submitting candidate JSONs to the verify API. The nonce makes guessing computationally hopeless and travels inside the certificate (not stored separately).
2. **Never disable a key on failed verification.** A key's lifecycle is driven *only* by issuance and expiry. Failed verify attempts are attacker-controlled input and must never change state. Brute-force is handled by **rate limiting per bank credential** (the authenticated caller), not per target company.
3. **Opaque base64 transport.** HMAC is over exact bytes, but JSON gets silently re-serialized by frameworks/parsers/email. So at issuance the JSON is serialized once and base64-encoded; what travels is `{"certificate": "<base64>", "tag": "<base64>"}`. No parser in the chain touches the inner bytes. At verify we base64-decode, HMAC over the decoded bytes, *then* parse to read the companyID.
4. **Key rotation ordering + mapping table.** KMS keys cannot be overwritten; rotation = create a new key, update the `company_id → keyId` mapping, disable the old key. The mapping table is security-critical — write access is locked to the Issue Lambda, with CloudTrail on writes.
5. **Harden the issuance path.** Issuance requires an existing *reviewed* scoring record (checked before `GenerateMac`), so a stolen credential cannot mint certificates from nothing. A CloudWatch alarm on the issue Lambda alerts on every issuance (H-2).
6. **Bank authentication.** mTLS is the designed primary authenticator; IP allowlisting is defense-in-depth (source IP taken from the TCP socket, never `X-Forwarded-For` unless behind a trusted proxy). Combined with API keys and HTTPS/TLS throughout; per-bank rate limits (from §2) also prevent probing which companies hold valid certificates.

> **Rotation ordering note.** `mapping_store.rotate_key()` does *create new key → activate new mapping → disable old key*. The mapping table is the verify path's source of truth, so the old key is unreachable the instant the new mapping is written; disabling the old key afterward is KMS-side cleanup. This satisfies the "one valid cert per company" invariant.

---

## 5. Company identifiers (LEI) and the Result artifact

- Internally we assign our own **company ID** and map it to the company's **LEI** (Legal Entity Identifier).
- **Do not expose LEI directly as the verification key/target.** The certificate carries the internal `companyID` (opaque) for the KMS key lookup; LEI is a mapping-table attribute, not the verification target. This prevents probing which companies hold valid certificates.
- The Result ZIP given to the company is split into two files (verification material separated from data):
  - **`Result.json`** — public-facing data: `lei`, `credibility_level`, `issued_at`, `application_id`, and the opaque base64 `certificate`. It deliberately does **not** contain the internal `company_id` or the tag.
  - **`Result.txt`** — the HMAC tag only (one line), used for verification and kept separate from `Result.json`.
- To verify, the Bank supplies the certificate (from `Result.json`) and the tag (from `Result.txt`) to `POST /v1/verify`.

---

## 6. Verification flow (end to end)

1. Bank POSTs `{certificate, tag}` to `POST /v1/verify` (authenticated by API key + IP allowlist).
2. Verify Lambda base64-decodes the certificate to raw bytes.
3. Parses the bytes as JSON to read `companyID`, checks `expiryDate`.
4. Looks up the company's current `keyId` in the mapping table.
5. Calls KMS `VerifyMac` over the **raw decoded bytes** with that key.
6. If the MAC verifies and the key is still enabled → **valid**; otherwise → **invalid**.

Rate limiting is applied **per bank credential** before any KMS call. A failed verification is **opaque** — the caller cannot distinguish expired vs tampered vs never-existed, and any failure (including transient network errors) returns `{valid: false}` rather than a 5xx.

---

## 7. Network / perimeter design & threat model

**Trust zones:** DMZ/edge (API Gateway custom domain, optional CloudFront) → application (Lambdas, no direct inbound) → data (S3/DynamoDB/KMS, internal only) → management (Console/CloudTrail, MFA). Serverless-first: Lambdas run outside a VPC and reach AWS services over the service network via IAM; an optional VPC layer (private subnets + DDB/S3/KMS VPC endpoints) is available for additional network isolation.

**Bank verify flow:** Bank TLS → (mTLS, designed) → API Gateway validates `x-api-key` + usage-plan throttle → Lambda authorizer checks `$context.identity.sourceIp` against the bank registry → Verify Lambda → `verify_certificate()` → DynamoDB + KMS `VerifyMac` → opaque `{"valid": true|false}`.

**Defense-in-depth auth stack:** TLS → mTLS (primary, designed) → API key (usage-plan tie) → IP allowlist (authorizer) → rate limit. Each layer has its own failure response.

**Threats addressed:** eavesdrop (TLS+mTLS); bank impersonation (mTLS+API key); stolen key from wrong IP (allowlist); brute-force cert guessing (128-bit nonce + rate limit); **DoS via mass failed verify (rate limit; explicitly NO KMS disable on failure)**; DoS against one company (rate limit keyed per bank, not per company); direct data-store access (IAM only); spoofed `X-Forwarded-For` (use `sourceIp` only); port scanning (single HTTPS endpoint, no EC2).

The bank registry stores only the **API key id** (`api_key_id`, a non-secret identifier); the authorizer resolves the bank by querying the `api_key_id` GSI and never scans the table. The raw API key / its hash is never written to DynamoDB — the plaintext key lives only in API Gateway / the operator's `.env`.

---

## 8. AWS stack

| Service | Purpose |
|---------|---------|
| **Cognito** | SME/Employee/Reviewer/Bank identity; JWTs; 4 groups; role mapping via group claims |
| **CloudFront + S3** | SPA hosting (OAC, HTTPS-only, SPA fallback) |
| **WAF** | Edge protection (optional; managed rule sets + per-IP rate limit) |
| **API Gateway** | REST API; usage plan + API key for `/v1/verify`; Cognito authorizer for workflow routes |
| **Lambda** | applications, upload, apply, employee, reviewer, result, issue, purge, notify, expiry, verify, authorizer |
| **KMS** | One HMAC key per company; `GenerateMac`/`VerifyMac` in-service; `k` never leaves KMS |
| **DynamoDB** | `applications` (state), `mapping` (company_id→keyId/status), `banks` (registry) |
| **S3** | `uploads`, `scoring`, `results` (48h lifecycle), `bank`, `web` |
| **SES** | Confirm / revision / rejection / result emails |
| **EventBridge** | Daily schedule → expiry Lambda |
| **CloudTrail / CloudWatch** | Multi-region CloudTrail trail (management + DynamoDB data events on all project tables + S3 object-level data events on all cert buckets + Lambda data events on all project functions + CloudTrail Insights for anomaly detection) → EventBridge rule on mapping-table writes → SNS `credit-cert-security-alerts-{env}`; CloudWatch alarm on the sole `kms:GenerateMac` Lambda caller + 5 metric filters on authorizer and verify log groups + 4 security alarms (auth denial burst, IP denied, authorizer exception, verify error); CloudWatch Logs with 90-day retention on API Gateway + 12 Lambda log groups (see `files_implemented/logging/`) |

---

## 9. Accepted limitations & hardening notes

These are deliberate demo simplifications or items requiring AWS-side changes; documented honestly rather than silently left:

- **Cognito auth in the SPA** sends the ID token as the Bearer and uses Amplify's default (`localStorage`) token storage. Production hardening: use the access token for API auth and in-memory/session token storage to reduce XSS exposure.
- **`/v1/verify` CORS is `*`** because the demo Bank UI is browser-based. Production banks call server-to-server and should tighten the origin.
- **mTLS is scaffolded, not deployed** (requires a custom domain + ACM). The demo uses API key + IP allowlist.
- **`ISSUANCE_FAILED` recovery** is manual: reset the application to `APPROVED` in DynamoDB and re-invoke the result Lambda. The async reviewer fan-out has no automatic retry; a proper fix would use an SQS DLQ.
- **VPC is single-AZ** (design specified two) and the private NACL is additive (no explicit deny-`*` rule).
- **Verify role** grants `kms:VerifyMac` on `Resource: "*"` (key ARNs are dynamic via rotation) — looser than ideal.
- **credibility_level** is not allowlisted in the crypto core (HMAC-protected anyway); it is validated against the fixed level set at the employee/reviewer handlers.
- **No persisted record of the issued certificate blob** — only the key mapping is stored; the nonce gives per-issuance uniqueness for replay purposes.
- **Step Functions is not used** — `state_machine.json` was removed (it was non-functional); DynamoDB `ConditionExpression` guards enforce state instead.
- **KMS data events are not supported on this account's legacy CloudTrail trail.** The ideal H-2 detective control is KMS data events (`resources.type = AWS::KMS::Key`) → EventBridge → SNS, which catches `GenerateMac` at the KMS layer regardless of the caller. However, AWS CloudTrail only supports KMS data events through CloudTrail Lake (Event Data Stores), not through basic multi-region trails — the API explicitly rejects `AWS::KMS::Key` as a `resources.type` value. The **implemented equivalent** is a CloudWatch alarm on `credit-cert-issue-{env}` Lambda Invocations → SNS. IAM guarantees this Lambda is the sole `kms:GenerateMac` caller (`issuance_lambda_policy` is the only policy with `GenerateMac`; `audit_iam.py` 39/39 confirms every other role is denied), so "issue Lambda invoked" and "GenerateMac called" are equivalent on this deployment. For production, upgrading to CloudTrail Lake and restoring KMS data events is recommended to eliminate the IAM dependency.

## 10. Deviations resolved on the real AWS account

Former deployment constraints that have been lifted on real AWS accounts: **17 IAM roles are actually deployed** (each Lambda on its own least-privilege role; a shared fallback role remains available via `--role-arn`), and **CloudFront hosts the SPA**. The Result ZIP download window is **48 hours** (lifecycle + presigned URL).
