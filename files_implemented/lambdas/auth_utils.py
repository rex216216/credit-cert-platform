"""Shared auth helpers for workflow Lambdas."""


def require_company_id(claims) -> str | None:
    """Return company_id from Cognito custom attribute, or None if missing."""
    cid = claims.get("custom:company_id")
    if cid and str(cid).strip():
        return str(cid).strip()
    return None


def parse_groups(claims) -> list[str]:
    """Normalize cognito:groups from API Gateway authorizer claims."""
    raw = claims.get("cognito:groups", [])
    if isinstance(raw, list):
        return [g for g in raw if g]
    if isinstance(raw, str) and raw.strip():
        return [g.strip() for g in raw.split(",") if g.strip()]
    return []
