# Data Storage

Storage provisioning and audit for the Credit Rating Certificate project.

- `provision_storage.py` — creates S3 buckets and DynamoDB tables with security settings
- `audit_storage.py` — verifies every security control (PASS/FAIL audit checks)

## Resources

| Resource | Purpose |
|----------|---------|
| S3 `credit-cert-uploads-{env}-{account}` | SME trade documents (`{company_id}/{filename}`) |
| S3 `credit-cert-scoring-{env}-{account}` | Staff scoring records (required before issuance) |
| S3 `credit-cert-results-{env}-{account}` | Result ZIP downloads (48h lifecycle) |
| S3 `credit-cert-bank-{env}-{account}` | Bank verification uploads |
| DynamoDB `credit-cert-mapping-{env}` | `company_id → keyId` mapping (DESIGN.md §4.4) |

There is **no certificates bucket** — issued certificates are held by the company (DESIGN.md §1).

## Security controls

- SSE-S3 on all buckets; DynamoDB encrypted at rest
- Bucket policies deny non-TLS (`aws:SecureTransport = false`)
- Public access blocked on all buckets
- S3 versioning + DynamoDB PITR for recoverability
- `{company_id}/` prefix convention enables per-SME IAM isolation

## How to run

```bash
pip install boto3
python provision_storage.py --env dev
python audit_storage.py --env dev
```

## Integration

- IAM policies should scope SME access to `.../${aws:PrincipalTag/company_id}/*` in uploads.
- Staff need read on uploads, write on scoring, and **no delete** on either.
- Mapping table writes must be limited to the issuance Lambda only.
- Run `audit_storage.py` in CI — exits non-zero on any failure.
