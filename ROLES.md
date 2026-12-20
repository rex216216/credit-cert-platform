# IAM Roles Reference

The system deploys **17 IAM roles** (5 human + 12 Lambda execution). This document explains what each does, when it is used, and why it exists. For the security rationale see [`DESIGN.md`](DESIGN.md); for how they are provisioned/audited see [`iam_implementation/README.md`](iam_implementation/README.md).

**Naming conventions**
- Human roles: `credit-cert-{role}-{env}` (e.g. `credit-cert-sme-dev`).
- Lambda roles: `credit-cert-{role}-role-{env}` (e.g. `credit-cert-issue-role-dev`); the reviewer handler is `credit-cert-reviewer-handler-role-{env}`.

---

## The governing principle

**Least privilege + separation of duties.** Every role gets only the permissions its job requires, and the three dangerous KMS capabilities are split across three different roles so that no single compromised credential can both run the platform *and* forge, revoke, or unilaterally verify certificates:

| KMS capability | Allowed role | Explicitly denied to |
|----------------|--------------|----------------------|
| `kms:GenerateMac` (issue a cert) | **issue** only | admin, staff, reviewer, verify, expiry |
| `kms:VerifyMac` (check a cert) | **verify** only | authorizer, bank |
| `kms:DisableKey` (revoke a key) | **expiry** (and issue during rotation) | verify |
| `kms:CreateKey` (new key material) | **issue** only | staff, reviewer, verify, expiry |

All KMS `Allow`s are additionally scoped by a resource tag (`aws:ResourceTag/project = credit-cert`) so the roles can't touch unrelated keys.

---

## Human roles (5)

| Role | Purpose | Used by | Why it matters |
|------|---------|---------|----------------|
| **sme** | Read/write/delete **only its own `{company_id}/`** uploads prefix; read its own results; read/query/scan its own applications; call the 5 SME API routes. Denied `kms:*`, `lambda:InvokeFunction`. | An SME user (Cognito `SME` group) uploading docs, submitting, downloading the Result ZIP. | **Multi-tenant data isolation.** The `${aws:PrincipalTag/company_id}` condition means one SME literally cannot see another company's documents — the boundary is enforced by IAM, not just by application code. |
| **staff** (Employee) | Read uploads; write scoring records; call `POST /v1/employee/score`. Denied `s3:DeleteObject` on uploads+scoring, denied `kms:GenerateMac/CreateKey/DisableKey`, denied DDB writes, denied invoking `/v1/issue`. | An Employee (Cognito `Employee` group) scoring an application. | **Principle of least privilege on documents.** Staff can read trade documents to score them but can *never* delete them and has no crypto or mapping access — an explicit `Deny` that overrides any accidental `Allow`. |
| **reviewer** | Read scoring records and uploads (for assigned companies only); read/write applications; call `POST /v1/reviewer/decide`. Denied `kms:GenerateMac/CreateKey`, denied `s3:DeleteObject`. | A Reviewer (Cognito `Reviewer` group) approving/rejecting. | **The approval gate.** The reviewer's decision is what triggers issuance, yet the reviewer itself cannot mint a certificate. This is the "Employee scores, Reviewer issues" separation of duties. |
| **bank** | Call `POST /v1/verify` only; read/write the dedicated bank bucket. Denied all S3 except the bank bucket (via `NotResource`), denied `dynamodb:*`, `kms:*`, `lambda:InvokeFunction`. | A Bank principal. **Not used in the live Cognito demo** — banks authenticate with an API key, so the verify call uses the *verify Lambda's* role, not this one. | **External caller, read-only.** Documents intent: a bank can verify certificates and manage its own uploads, and can never reach raw documents, the mapping table, or KMS. |
| **admin** | Manage infrastructure (S3 bucket config, DynamoDB describe/list, KMS create/disable/describe, CloudTrail lookup, logs, IAM get/list). **Explicitly denied `kms:GenerateMac`.** | A platform administrator. **Not used in the live Cognito demo** — there is no `admin` Cognito group, so it is never assumed via the app flow. | **Separation of duties for operators.** An admin can run and inspect the platform but cannot forge certificates. The explicit `Deny` makes forgery structurally impossible even for the most privileged human. |

> **Runtime note:** only `sme`, `staff`, and `reviewer` are assumed through the app's Cognito flow (groups `SME`, `Employee`, `Reviewer`). `bank` and `admin` are deployed as design documentation and Console-assumption roles, not runtime-enforced in the demo.

---

## Lambda execution roles (12)

### The crypto trio (essential, never merge)

| Role | Permissions | When used | Why it matters |
|------|-------------|-----------|----------------|
| **issue** | `kms:GenerateMac`, `CreateKey`, `DisableKey`, `DescribeKey`, `ScheduleKeyDeletion`, `CreateAlias`, `UpdateAlias`, `TagResource` (all on `project=credit-cert` keys); read uploads+scoring; **mapping-table read/write**; read applications. Denied `s3:DeleteObject`. | Invoked **synchronously** by `result_handler` when a Reviewer approves. | **The only role that can mint a certificate** (and the only one that can write the company→key mapping). Every other role is denied `GenerateMac`. This is the forge-capability isolation — the single most important boundary in the system. |
| **verify** | `kms:VerifyMac` only (tagged keys); mapping-table `GetItem`. Denied `GenerateMac`, `CreateKey`, `DisableKey`, `ScheduleKeyDeletion`, all mapping writes, all `s3:*`. | The bank-facing `POST /v1/verify` endpoint. | **Isolates the public API.** A compromised verify Lambda cannot mint certs, cannot revoke keys, cannot mutate the mapping, cannot read documents. It can only answer "is this cert valid?". |
| **expiry** | `kms:DisableKey`, `ScheduleKeyDeletion`, `DescribeKey` (tagged); mapping `Scan`/`Update`. Denied `GenerateMac`, `CreateKey`. | Triggered by a **daily EventBridge schedule**. | **Revocation isolation.** Key lifecycle is driven only by issuance (issue) and scheduled expiry — never by verification outcomes. Confining `DisableKey` to expiry (plus issue during rotation) is what makes "failed verify can't be a DoS" structurally true. |

### Workflow handler roles

| Role | Permissions | When used | Why it matters |
|------|-------------|-----------|----------------|
| **applications** | Full CRUD (get/put/update/scan/query) on the applications table only. Denied `kms:*`, `s3:*`. | `POST /v1/applications` (create), `GET /v1/applications/status` (list). | Least-privilege entry point — touches exactly one table, no storage or crypto. |
| **upload** | Applications `GetItem`; uploads read/write/list/delete; scoring read. Denied `kms:*`. | `PUT/DELETE /v1/upload`, `GET /v1/documents`, `GET /v1/scoring`. | Manages presigned URLs and document listing (state-guarded to DRAFT). Holds delete on uploads only so it can manage replacements. |
| **apply** | Applications `Get/Update`; uploads `ListBucket`; invoke `notify` only. Denied all KMS crypto actions. | `POST /v1/apply` (DRAFT → EMPLOYEE_REVIEW), then async CONFIRM email. | State transition + verification that ≥1 PDF exists. Notably **cannot invoke `issue`** — issuance is unreachable from the apply path. |
| **employee** | Applications `Get/Update`; scoring `Put/GetObject`. Denied `s3:DeleteObject`, `kms:*`. | `POST /v1/employee/score` (writes the scoring record). | Writes the scoring record (with `reviewed:true`), cannot delete documents or touch crypto. |
| **reviewer_handler** | Applications `Get/Update`; scoring `Get/Head/Put`; invoke `result`, `purge`, `notify`. Denied `kms:GenerateMac/CreateKey`, `s3:DeleteObject`. | `POST /v1/reviewer/decide`, then async fan-out. | The decision point. It can *trigger* issuance (by invoking `result`, which invokes `issue`) but cannot `GenerateMac` itself — preserving separation even though it sits one hop from the crypto action. |
| **result** | Read uploads/scoring; write results bucket; applications `Get/Update`; invoke `issue` + `notify`. Denied `s3:DeleteObject`, `kms:VerifyMac`, mapping `Put/Delete`. | Invoked async by `reviewer_handler` on APPROVED. | Orchestrates the Result ZIP + presigned URL + RESULT email. It invokes `issue` for the MAC but holds no crypto permission itself — keeping packaging separate from signing. |
| **purge** | `s3:DeleteObject` on uploads only; applications `Update`. Denied `kms:*`, `s3:PutObject` (results). | Invoked async on APPROVED and REJECTED. | **The only deleter.** No human role and no other Lambda can delete uploaded documents — data minimization is centralized here so "evidence is purged on terminal decision" can't be bypassed. |
| **notify** | `ses:SendEmail`/`SendRawEmail`; applications `GetItem`. Denied `kms:*`, `s3:*`, DDB writes. | Invoked async by `apply` (CONFIRM), `reviewer_handler` (REVISION/REJECTED), `result` (RESULT). | Email sending kept in its own sandbox — a notify compromise can send mail and read a recipient, nothing else. |
| **authorizer** | Bank-registry `Query` on `api_key_id` GSI. Denied `kms:*`, `s3:*`. | The API Gateway REQUEST authorizer for `POST /v1/verify`. | Authenticates the bank (resolves the registry via the `api_key_id` GSI + IP allowlist + optional mTLS subject) and emits an Allow/Deny policy — without any access to crypto, documents, or the mapping. |

---

## When each role fires (end-to-end)

```
SME creates app          → applications
SME uploads PDF          → upload   (bytes go direct to S3 via presigned URL)
SME submits              → apply    → notify (CONFIRM email)
Employee scores          → employee
Reviewer APPROVED        → reviewer_handler
                           ├─ result → issue (kms:GenerateMac) → notify (RESULT email)
                           └─ purge  (deletes uploads)
Reviewer REJECTED        → reviewer_handler → purge + notify (REJECTED email)
Reviewer NEEDS_REVISION  → reviewer_handler → notify (REVISION email)
Daily schedule           → expiry   (kms:DisableKey on expired keys)
Bank verifies a cert     → authorizer (Allow/Deny) → verify (kms:VerifyMac)
```

---

## Are all 17 important?

Not equally. They fall into three tiers:

1. **Essential — never merge (6):** `issue`, `verify`, `expiry` (the crypto-action trio) and `sme`, `staff`, `reviewer` (separation of duties + data isolation). These are where "many roles" is doing real security work. The GenerateMac / VerifyMac / DisableKey split is the core of the design.

2. **Design-only in the demo (2):** `admin` and `bank` are deployed but never assumed through the app's Cognito flow (no `admin` group exists; banks use an API key). They document intent and support IAM audit demonstrations. They could be removed with **zero runtime impact** — you'd only lose the design-documentation artifact.

3. **Legitimately consolidatable (9):** the routine workflow handlers (`applications`, `upload`, `apply`, `employee`, `reviewer_handler`, `result`, `notify`, `purge`). These can be merged into fewer roles — e.g. one `workflow` role for the state-machine handlers — **without weakening the crypto boundary**, because none of them holds `GenerateMac` (that stays with `issue`). The trade-off is larger blast radius (a compromised merged role can do more). If consolidating, keep `notify` (email capability) and `purge` (the sole delete capability) separate.

**Recommendation:** for this security-focused project, keep all 17 — the granular least-privilege plus `audit_iam.py` proving each Lambda "can only do its job" is the core security audit story. For a production system with a small team, drop `admin`/`bank` and merge the Tier-3 state-machine handlers, but **never merge the `issue`/`verify`/`expiry` trio**.

---

## How the boundaries are enforced (defense in depth)

1. **IAM** — the 17 roles are deployed for real on the account (`provision_iam.py` / `provision_workflow.py`). `kms:GenerateMac` appears in exactly one policy; `kms:VerifyMac` in exactly one; mapping-table write in exactly one.
2. **Application** — every handler re-checks `cognito:groups` via `auth_utils.parse_groups`, and `issue_handler` re-verifies APPROVED status + a *reviewed* scoring record before issuing. This is the runtime backstop when custom roles cannot be assumed (a shared fallback role via `--role-arn`).
3. **Audit** — `iam_implementation/audit_iam.py` runs AWS's own `iam:SimulatePrincipalPolicy` over every role and exits non-zero on any boundary violation, so it doubles as a CI guardrail against IAM drift.

## Quick reference

| Role | One-line job | Tier |
|------|--------------|------|
| issue | Mint certificates + write the key mapping (sole `GenerateMac`) | essential |
| verify | Answer "is this cert valid?" (sole `VerifyMac`) | essential |
| expiry | Disable/schedule-deletion of expired keys | essential |
| sme | Own-prefix document isolation per company | essential |
| staff | Score documents, never delete, no crypto | essential |
| reviewer | Approve/reject — triggers but cannot mint | essential |
| applications | Create/list applications | consolidatable |
| upload | Presigned URLs + document listing | consolidatable |
| apply | DRAFT→EMPLOYEE_REVIEW + confirm email | consolidatable |
| employee | Write the scoring record | consolidatable |
| reviewer_handler | Final decision + async fan-out | consolidatable |
| result | Package Result ZIP, invoke issue + notify | consolidatable |
| notify | SES email fan-out (keep separate: email capability) | consolidatable* |
| purge | The only document deleter (keep separate: delete capability) | consolidatable* |
| authorizer | Authenticate the bank for `/v1/verify` | essential (perimeter) |
| bank | External verify-only principal | design-only |
| admin | Operate the platform, denied `GenerateMac` | design-only |

\* `notify` and `purge` are consolidatable in principle but worth keeping separate so email-sending and deletion remain isolated capabilities.
