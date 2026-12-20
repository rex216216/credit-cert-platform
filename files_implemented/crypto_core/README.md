# Crypto Core (DESIGN.md §4–§6)

The certificate issuance/verification core. Runs and tests entirely
without AWS credentials via local fakes; swap in the real KMS/DynamoDB
clients only at the Lambda boundary.

## Files

| File | Role |
|------|------|
| `certificate.py` | Certificate byte format: build, base64 wrap/unwrap, parse. Pure Python, no AWS. |
| `kms_client.py` | Thin wrapper over boto3 KMS: create key, GenerateMac, VerifyMac, DisableKey. |
| `mapping_store.py` | DynamoDB mapping table access + `rotate_key()`, which sequences key rotation in the exact order DESIGN.md §4.4 requires. |
| `service.py` | `issue_certificate()` and `verify_certificate()` — the two Lambda entry points, DESIGN.md §6. |
| `expiry_lambda.py` | Scheduled Lambda that disables keys past `expiry_date`. |
| `test_service.py` | Unit tests, no AWS needed — **16 tests**. |
| `test_kms_client.py` | KMS alias rotation tests (mocked boto3) — **2 tests** |

**Total: 18/18 passing** (run via `python ci_pipeline.py --static-only`).

## Design decisions this code enforces

- **HMAC-SHA-256 via KMS `GenerateMac`/`VerifyMac`**, never raw encryption (§3).
- **128-bit nonce inside every certificate** (§4.1) — makes a stolen tag useless without the exact original certificate bytes.
- **Verification never mutates state.** `verify_mac()` returns `False` for every failure mode (disabled key, bad MAC, tampered bytes) and never raises or disables anything (§4.2, §7). Rate limiting belongs one layer up, at the API/authorizer, per bank credential.
- **Rotation ordering**: `rotate_key()` creates the new key, activates the new mapping (which is what verification actually trusts), and only then disables the old key — so there's never a window with two valid keys for one company (§4.4).
- **Opaque base64 transport** (§4.3): `encode_blob`/`decode_blob` guarantee the HMAC always covers the exact original bytes, immune to JSON re-serialization anywhere in the transport chain.
- **Issuance requires a reviewed scoring record** (§4.5): `issue_certificate()` takes `has_reviewed_scoring_record` as an injected check and raises `IssuanceNotAllowed` if it's not satisfied — wire this to the scoring-bucket lookup in the real Lambda.

## Tests as attack scenarios

`test_service.py` maps each test to a threat scenario in DESIGN.md §7:

- Tampering with one byte → fails
- Upgrading credibility level → fails
- Old certificate dies after re-issuance (downgrade fraud blocked)
- Stolen tag + guessed fields (the ex-employee scenario) → fails without the nonce
- 100 garbage verification attempts → key survives, real cert still verifies afterward (proves §4.2: verification never disables anything)
- Certificate round-tripped through the OUTER transport JSON → still verifies (proves §4.3 base64 wrapping works)
- Same certificate data, differently-serialized bytes → fails (demonstrates *why* §4.3 is needed)
- Malformed/garbage blobs never crash the verifier, always return `False`

Run them:

```
pip install boto3 pytest
python -m pytest test_service.py test_kms_client.py -v
```

## Integration notes

- **Frontend:** call APIs backed by `service.issue_certificate()` / `verify_certificate()` — do not reimplement crypto in the UI.
- **Storage:** `mapping_store.MappingStore` targets `credit-cert-mapping-{env}` from `data_storage/provision_storage.py`.
- **IAM:** `GenerateMac`/`CreateKey`/rotation `DisableKey` → issuance Lambda; `VerifyMac` → verify Lambda only; expiry `DisableKey` → expiry Lambda only.
- **Network (§4.6):** rate limiting and bank auth belong in API Gateway / the authorizer before `verify_certificate()` is called.
