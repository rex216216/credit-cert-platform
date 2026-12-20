"""Resource naming and defaults for the credit-cert network layer.."""

REGION = "us-east-1"
STAGE = "dev"

# API Gateway usage plan throttling (DESIGN.md §4.2, §4.6)
THROTTLE_RATE = 10
THROTTLE_BURST = 20
DAILY_QUOTA = 10000

# VPC layout (Phase 2 — provision_vpc.py)
VPC_CIDR = "10.10.0.0/16"
PUBLIC_SUBNET_CIDR = "10.10.1.0/24"
PRIVATE_SUBNET_CIDR = "10.10.10.0/24"


def resource_names(env: str) -> dict:
    return {
        "api_name": f"credit-cert-api-{env}",
        "verify_lambda": f"credit-cert-verify-{env}",
        "authorizer_lambda": f"credit-cert-bank-authorizer-{env}",
        "bank_registry_table": f"credit-cert-banks-{env}",
        "mapping_table": f"credit-cert-mapping-{env}",
        "usage_plan": f"bank-verify-plan-{env}",
        "api_key_name": f"bank-demo-key-{env}",
        "log_group": f"/aws/apigateway/credit-cert-{env}",
        "vpc_name": f"credit-cert-vpc-{env}",
        "public_subnet": f"credit-cert-public-{env}",
        "private_subnet": f"credit-cert-private-{env}",
        "sg_lambda": f"credit-cert-lambda-sg-{env}",
        "sg_endpoints": f"credit-cert-vpce-sg-{env}",
        "verify_role": f"credit-cert-verify-role-{env}",
        "authorizer_role": f"credit-cert-authorizer-role-{env}",
    }
