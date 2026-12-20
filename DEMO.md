# Demo Runbook

**~30 minutes · `us-east-1` · 4 roles.** Short checklist for a live demo. For architecture and security rationale read [`DESIGN.md`](DESIGN.md); for deployment read [`DEPLOY.md`](DEPLOY.md).

---

## Before you start

1. AWS CLI signed in: `aws login --region us-east-1` then `aws sts get-caller-identity`.
2. `.env` at project root has `AWS_ACCOUNT_ID`, `DEMO_ALLOWED_IP`, `SES_SENDER`, `SES_OVERRIDE_RECIPIENT`.
3. Dependencies installed: `pip install -r requirements.txt` and `cd files_implemented/frontend && npm install`.

## Deploy

```bash
bash deploy.sh
```

Windows alternative:

```powershell
powershell -ExecutionPolicy Bypass -File deploy.ps1
```

Open the CloudFront URL the script prints — that is your demo URL.

## Live demo script (4 roles, ~7 min)

Log in / out between roles. Password `Demo123!`.

| Step | Login | Action | Talking point |
|------|-------|--------|---------------|
| 1 | `sme@test.com` | **+ New Application** → select the DRAFT row → upload a PDF → **Submit** | Presigned S3 upload; submit blocked until ≥1 PDF. CONFIRM email arrives at your `SES_OVERRIDE_RECIPIENT`. |
| 2 | `employee@test.com` | Open app → open PDF links → **SCORE** + level OR **REJECT** + reason → submit | Read-only docs; employee may recommend reject without scoring. |
| 3 | `reviewer@test.com` | Review recommendation + doc links → **APPROVED** (or revise/reject) | If employee recommended REJECT, reviewer must set a credibility_level override to approve. Triggers `result_handler` → `issue_handler` (KMS HMAC) → Result ZIP async. |
| 4 | `sme@test.com` | Wait for **Generating certificate…** to clear (~5–30s) → **Download Result ZIP** | Result ZIP appears in the portal; RESULT email arrives ("log in to download"). |
| 5 | `bank@test.com` | Upload the Result ZIP → **Verify** | API key + IP allowlist; constant-time HMAC via KMS `VerifyMac`. |

Expected Bank result: **VALID — certificate is authentic**.

**Tamper demo:** as Bank, change one character in the certificate field → **Verify** → **INVALID**.

## Backup: verify-only demo (if the main flow breaks)

```bash
python demo_seed.py     # creates a demo KMS key + mapping row + signed cert; prints curl commands
```

Bank view → **Load demo certificate** → **Verify** → VALID. `demo_seed.py` also prints curl commands (valid, tampered, missing API key).

## Optional: live security checks

```bash
python iam_implementation/audit_iam.py --env dev --account <AWS_ACCOUNT_ID>
python files_implemented/data_storage/audit_storage.py --env dev
python network_implementation/audit_network.py --env dev
python files_implemented/logging/audit_logging.py --env dev --account <ACCOUNT_ID>
python ci_pipeline.py --static-only   # 88 unit tests
```

## Monitoring demo (3 minutes)

1. **CloudWatch** → Alarms → filter `credit-cert` → show the H-2 issue-Lambda alarm and security alarms
2. **CloudTrail** → Trails → `credit-cert-trail-dev` → Data events tab → show DDB + S3 + Lambda selectors
3. **CloudWatch** → Log groups → filter `credit-cert` → 90-day retention
4. **SNS** → Topics → `credit-cert-security-alerts-dev` → confirmed subscriptions
5. **SES** → Verified identities → sender address verified
6. Show the SES CONFIRM + RESULT emails in your inbox

## Gotchas

| Issue | Fix |
|-------|-----|
| Login fails | Confirm user exists in Cognito; re-run `python create_test_users.py` |
| SME upload does nothing | Select a **DRAFT** application first |
| Stuck on **generating…** | Check CloudWatch logs for `credit-cert-result-dev`; verify SES and `ISSUE_FUNCTION` env |
| Bank verify 403 | `DEMO_ALLOWED_IP` must match your egress IP; add IPs to the bank registry (DEPLOY.md §10) |
| Email not arriving | Verify sender + recipient in SES Console (sandbox) |
| `Failed to fetch dynamically imported module` | Hard refresh `Ctrl+Shift+R` |

## Security hygiene

Never commit `.env`, `storage-state-*.json`, `network_implementation/network-state-*.json`, or `cognito-state-*.json`. These paths are listed in `.gitignore`. To reset demo data without tearing down infra, run `python cleanup.py`.
