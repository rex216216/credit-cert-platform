# Network layer

This folder implements the **network layer** for the Credit Rating Certificate project: provision with security baked in, then audit with PASS/FAIL checks.

**Design spec:** [`../DESIGN.md`](../DESIGN.md) §7

## What it provides

| Resource | Name | Purpose |
|----------|------|---------|
| REST API | `credit-cert-api-{env}` | Public HTTPS entry for Bank verify |
| Route | `POST /v1/verify` | Certificate verification |
| Route | `GET /v1/health` | Smoke test / monitoring |
| Lambda | `credit-cert-verify-{env}` | Calls `verify_certificate()` or stub |
| Lambda | `credit-cert-bank-authorizer-{env}` | IP allowlist from bank registry |
| DynamoDB | `credit-cert-banks-{env}` | Bank API key + allowed source IPs |
| Usage plan | `bank-verify-plan-{env}` | Rate limit per bank |
| API key | `bank-demo-key-{env}` | Demo bank credential |

## How to run

```bash
pip install boto3 pytest

# After storage provisioning
python provision_network.py --env dev
python provision_network.py --env dev --use-crypto
python provision_network.py --env dev --with-vpc
python audit_network.py --env dev
python -m pytest tests/test_handlers.py -v
```

### Call the verify API

```bash
curl -s -X POST "https://{api-id}.execute-api.us-east-1.amazonaws.com/dev/v1/verify" \
  -H "Content-Type: application/json" \
  -H "x-api-key: YOUR_API_KEY" \
  -d '{"certificate":"BASE64","tag":"BASE64"}'
```

## Files

| File | Role |
|------|------|
| `config.py` | Resource names, throttle defaults, VPC CIDRs |
| `provision_network.py` | Main provisioning script |
| `provision_vpc.py` | VPC/IGW/NAT/SG/NACL/endpoints (`--with-vpc`) |
| `provision_cloudfront.py` | CloudFront distribution for the SPA |
| `provision_waf.py` | Optional WAF Web ACL |
| `provision_mtls.py` | mTLS scaffold (not deployed by default) |
| `audit_network.py` | PASS/FAIL security checks |
| `lambdas/` | verify, authorizer, stub handlers |
| `tests/test_handlers.py` | Local handler unit tests |

## Integration

- Run `provision_storage.py` before network provisioning.
- Use `--use-crypto` to bundle `crypto_core/` into the verify Lambda.
- Replace minimal Lambda execution roles with tighter IAM policies from `iam_implementation/`.
- Bank UI POSTs to `{invoke_url}/v1/verify` with header `x-api-key` — do not reimplement HMAC in the frontend.

## Accepted limitations

- mTLS requires custom domain + ACM; demo uses API key + IP allowlist (DESIGN.md §9).
- Authorizer resolves banks by `api_key_id` GSI — no secret material stored at rest.
