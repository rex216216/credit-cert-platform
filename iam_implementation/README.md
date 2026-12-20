# IAM and User Policy

This folder implements the **identity and access layer** for the Credit Rating Certificate project. Provision with security baked in, then audit with PASS/FAIL checks.

**Parent security spec:** [`../DESIGN.md`](../DESIGN.md) §2  
**Network perimeter design:** [`../DESIGN.md`](../DESIGN.md) §7

## What it provides

| Principal / role | Allowed | Enforced denial |
|------------------|---------|-----------------|
| **SME** | read/write **only** its own `{company_id}/` prefix in the uploads bucket | any other company's prefix; any delete |
| **Staff** | read uploads, write scoring, trigger issuance | **never** delete documents; no mapping write; no direct KMS |
| **Bank** | `execute-api:Invoke` on `POST /v1/verify` only | S3 / DynamoDB / KMS / direct Lambda — all denied |
| **Admin** | manage resources, read CloudTrail | **`kms:GenerateMac` explicitly denied** |
| **Verify Lambda** | `kms:VerifyMac`, `dynamodb:GetItem` on mapping | GenerateMac, key mgmt, mapping write, S3 |
| **Issue Lambda** | `GenerateMac`, `CreateKey`, `DisableKey`, S3 read, mapping **write** | delete documents |
| **Expiry Lambda** | `DisableKey`, mapping scan/update | GenerateMac, CreateKey |
| **Authorizer Lambda** | `GetItem`/`Scan` on bank registry | all KMS and S3 |

## Files

| File | Role |
|------|------|
| `config.py` | Role names + role→policy→trust wiring |
| `provision_iam.py` | Creates 17 roles (5 human + 12 Lambda); `--dry-run` renders JSON only |
| `audit_iam.py` | Proves boundaries via `iam:SimulatePrincipalPolicy` |
| `policies/*.json` | Policy + trust documents |
| `tests/test_policies.py` | Static policy JSON checks — **39 tests** |

## How to run

```bash
pip install pytest boto3
python -m pytest tests/test_policies.py -v
python provision_iam.py --env dev --api-id YOUR_API_ID --dry-run
python provision_iam.py --env dev --api-id YOUR_API_ID
python audit_iam.py --env dev
```

If role creation is blocked (e.g. sandbox accounts), use `--dry-run` to render policy JSON for manual Console upload.

## Integration

- **Network:** pass API Gateway id via `--api-id`. Bank is scoped to `POST /v1/verify`; Staff to `POST /v1/employee/score`.
- **Storage/crypto:** Lambda policies target mapping, uploads, and scoring resources from `provision_storage.py`. Tag KMS keys with `project=credit-cert`.
- **Frontend:** SME principals need a `company_id` tag at registration for ABAC isolation.
- **CI:** `audit_iam.py` exits 0 only when all checks pass — safe to wire into `ci_pipeline.py`.
