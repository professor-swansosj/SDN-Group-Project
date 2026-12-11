"""Essential MVP collection integration tests."""

from pathlib import Path
from unittest.mock import MagicMock

import pytest

from src.network.credentials import load_device_credentials
from src.network.errors import CredentialValidationError
from src.network.errors import CollectionRequestError
from src.network.retrieval import collect_from_endpoint
from src.network.service import collect_configuration


FIXTURES = (
    Path(__file__).parent / "fixtures" / "configs"
)

ENVIRONMENT = {
    "NETSHIELD_DEVICE_HOST": "router.example",
    "NETSHIELD_DEVICE_PORT": "22",
    "NETSHIELD_DEVICE_TYPE": "cisco_ios",
    "NETSHIELD_DEVICE_USERNAME": "synthetic-user",
    "NETSHIELD_DEVICE_PASSWORD": "SYNTHETIC_TEST_ONLY",
}


def test_service_offline_success():

    result = collect_configuration(
        mode="offline",
        file_path=FIXTURES / "secure_router.txt",
    )

    assert result["status"] == "SUCCESS"
    assert result["device_record"]["running_config"]
    assert result["failure"] is None


def test_service_offline_failure():

    result = collect_configuration(
        mode="offline",
        file_path=FIXTURES / "incomplete_router.txt",
    )

    assert result["status"] == "FAILED"
    assert result["device_record"]["running_config"] is None


def test_service_requires_authorization(monkeypatch):

    connection = MagicMock()

    monkeypatch.setattr(
        "src.network.service.collect_from_endpoint",
        connection,
    )

    with pytest.raises(CollectionRequestError):

        collect_configuration(mode="live")

    connection.assert_not_called()


def test_credentials_accept_dns_endpoint():

    credentials = load_device_credentials(ENVIRONMENT)

    assert credentials.host == "router.example"


def test_credentials_reject_ambiguous_endpoint():

    environment = {
        **ENVIRONMENT,
        "NETSHIELD_DEVICE_HOST": "0x7f000001",
    }

    with pytest.raises(CredentialValidationError):

        load_device_credentials(environment)


def test_dns_collection_uses_connected_peer(monkeypatch):

    manager = MagicMock()
    connection = manager.return_value.__enter__.return_value

    transport = connection.remote_conn_pre.get_transport.return_value

    transport.is_active.return_value = True
    transport.is_authenticated.return_value = True
    transport.getpeername.return_value = ("192.0.2.50", 22)

    connection.send_command.return_value = (
        FIXTURES / "secure_router.txt"
    ).read_text()

    monkeypatch.setattr(
        "src.network.retrieval.managed_connection",
        manager,
    )

    result = collect_from_endpoint(
        environment=ENVIRONMENT,
    )

    assert result["status"] == "SUCCESS"
    assert result["device_record"]["ip_address"] == "192.0.2.50"

    assert (
        manager.call_args.kwargs["environment"]
        ["NETSHIELD_DEVICE_HOST"] == "router.example"
    )

    connection.send_command.assert_called_once()
    manager.return_value.__exit__.assert_called_once()


def test_invalid_peer_prevents_retrieval(monkeypatch):

    manager = MagicMock()
    connection = manager.return_value.__enter__.return_value

    transport = connection.remote_conn_pre.get_transport.return_value

    transport.is_active.return_value = True
    transport.is_authenticated.return_value = True
    transport.getpeername.return_value = ("unknown", 0)

    monkeypatch.setattr(
        "src.network.retrieval.managed_connection",
        manager,
    )

    result = collect_from_endpoint(
        environment=ENVIRONMENT,
    )

    assert result["status"] == "FAILED"
    assert result["device_record"] is None

    connection.send_command.assert_not_called()
    manager.return_value.__exit__.assert_called_once()
