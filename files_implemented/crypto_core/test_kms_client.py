"""Unit tests for kms_client alias handling (no AWS credentials)."""

from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

from kms_client import KmsHmacClient


def _already_exists_error():
    return ClientError(
        {"Error": {"Code": "AlreadyExistsException", "Message": "Alias already exists"}},
        "CreateAlias",
    )


@patch("kms_client.boto3.client")
def test_create_company_key_uses_update_alias_when_alias_exists(mock_boto_client):
    kms_api = MagicMock()
    mock_boto_client.return_value = kms_api
    kms_api.create_key.return_value = {"KeyMetadata": {"KeyId": "new-key-id"}}
    kms_api.create_alias.side_effect = _already_exists_error()

    client = KmsHmacClient(region_name="us-east-1")
    key_id = client.create_company_key("DEMO-C001")

    assert key_id == "new-key-id"
    kms_api.create_alias.assert_called_once_with(
        AliasName="alias/credit-cert-DEMO-C001", TargetKeyId="new-key-id"
    )
    kms_api.update_alias.assert_called_once_with(
        AliasName="alias/credit-cert-DEMO-C001", TargetKeyId="new-key-id"
    )


@patch("kms_client.boto3.client")
def test_create_company_key_creates_alias_on_first_issue(mock_boto_client):
    kms_api = MagicMock()
    mock_boto_client.return_value = kms_api
    kms_api.create_key.return_value = {"KeyMetadata": {"KeyId": "first-key-id"}}

    client = KmsHmacClient(region_name="us-east-1")
    key_id = client.create_company_key("DEMO-C001")

    assert key_id == "first-key-id"
    kms_api.create_alias.assert_called_once()
    kms_api.update_alias.assert_not_called()
