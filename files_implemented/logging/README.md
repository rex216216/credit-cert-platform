# Logging & Monitoring (audit findings LOG-01/H-2, LOG-05, LOG-06)

This is the write-up for the logging/monitoring layer added to close the three
monitoring gaps from the security audit. Files:

- `config.py` — resource names + pure builder functions for the CloudTrail bucket
  policy, the trail `AdvancedEventSelectors`, the EventBridge rule patterns, and
  the SNS topic policy (unit-tested, no AWS)
- `provision_logging.py` — creates the resources, idempotently
- `audit_logging.py` — verifies every control is in effect (PASS/FAIL, CI-safe)
- `tests/test_logging.py` — static tests for the builders (joins `ci_pipeline.py --static-only`)

## What it builds

| Resource | Purpose |
|----------|---------|
| S3 bucket `credit-cert-cloudtrail-{env}-{account}` | CloudTrail log storage (SSE-S3, versioning, public-access blocked, CloudTrail bucket policy) |
| CloudTrail trail `credit-cert-trail-{env}` | Multi-region, log-file-validation; **management + DynamoDB data events (all project tables) + S3 object-level data events (cert buckets) + Lambda data events** |
| SNS topic `credit-cert-security-alerts-{env}` | Alert delivery (email subscription; topic policy lets EventBridge and CloudWatch publish) |
| CloudWatch alarm on `credit-cert-issue-{env}` | Fires on issue-Lambda Invocations → SNS (**H-2** — sole `kms:GenerateMac` caller) |
| EventBridge rule `credit-cert-alert-mapping-write-{env}` | Fires on mapping-table `PutItem`/`UpdateItem`/`DeleteItem` → SNS (**LOG-05**) |
| CloudWatch metric filters + security alarms | Auth denial burst, IP denied, authorizer exceptions, verify errors |
| CloudWatch Logs retention | `put_retention_policy(90)` on `/aws/apigateway/credit-cert-{env}` and every `/aws/lambda/credit-cert-*-{env}` group (**LOG-06**) |

**H-2 detective control:** KMS CloudTrail data events are **not** enabled on this
account's legacy trail (the API rejects `resources.type = AWS::KMS::Key` for basic
trails). Instead, a CloudWatch alarm on `credit-cert-issue-{env}` Lambda
Invocations alerts on every issuance — IAM guarantees this Lambda is the sole
`kms:GenerateMac` caller. See `DESIGN.md` §9.

## Design decisions worth recording

- **KMS data events are intentionally omitted** from the trail selectors. The
  implemented equivalent is the issue-Lambda CloudWatch alarm (see above).
- **DynamoDB data events are scoped to all project tables** (applications,
  mapping, banks) — stable ARNs, low noise at demo scale.
- **Mapping-table writes use EventBridge → SNS** (LOG-05). H-2 uses
  **CloudWatch alarm → SNS** on the issue Lambda.
- **The SNS email subscription stays `PendingConfirmation` until the operator
  clicks the confirmation link** AWS sends. `audit_logging.py` reports this as a
  `[NOTE]`, not a FAIL, so CI stays green.

## How to run

```
pip install boto3
python provision_logging.py --env dev --account <ACCOUNT_ID>
python audit_logging.py --env dev          # account auto-resolved from logging-state/.env/STS
```

Set `SECURITY_ALERT_EMAIL` (falls back to `SES_SENDER`) in the project-root
`.env` before running the provisioner. Region defaults to `us-east-1`.

## Caveats

- `put_retention_policy` applies only to log groups that already exist. New
  Lambda log groups (created on first invocation after the provisioner runs)
  won't inherit. The provisioner is fully re-runnable — re-run it (the deploy
  script does this automatically after the demo seed) to pick up new groups.
- CloudTrail data events for DynamoDB/S3/Lambda incur standard CloudTrail
  data-event pricing; at demo scale this is negligible.

## Integration notes

- `ci_pipeline.py`: the static suite also runs `tests/test_logging.py`; the
  audit phase also runs `audit_logging.py`.
- `deploy.sh`: a logging step runs after the Workflow Lambdas (so their log
  groups exist), and again after `demo_seed.py` (retention re-applied).
- **Purely additive:** no new IAM role, no policy change, no change to
  `kms:GenerateMac` scoping, the verify path, or key-disable logic.
