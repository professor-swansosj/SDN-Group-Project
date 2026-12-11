"""
NetShield - Network Security Analyzer

Automated tests for secure credential management.
"""

import logging

from dataclasses import FrozenInstanceError

import pytest

from src.network.credentials import (
    DeviceCredentials,
    load_device_credentials,
)


SYNTHETIC_ENVIRONMENT = {
    "NETSHIELD_DEVICE_HOST": "192.0.2.10",
    "NETSHIELD_DEVICE_PORT": "22",
    "NETSHIELD_DEVICE_TYPE": "cisco_ios",
    "NETSHIELD_DEVICE_USERNAME": "synthetic-user",
    "NETSHIELD_DEVICE_PASSWORD": "SYNTHETIC_TEST_ONLY",
}


# Successful credential retrieval


def test_load_valid_credentials():

    credentials = load_device_credentials(
        SYNTHETIC_ENVIRONMENT
    )

    assert isinstance(credentials, DeviceCredentials)
    assert credentials.host == "192.0.2.10"
    assert credentials.port == 22
    assert credentials.device_type == "cisco_ios"
    assert credentials.username == "synthetic-user"
    assert credentials.password == "SYNTHETIC_TEST_ONLY"


def test_default_connection_settings():

    environment = {
        "NETSHIELD_DEVICE_HOST": "192.0.2.10",
        "NETSHIELD_DEVICE_USERNAME": "synthetic-user",
        "NETSHIELD_DEVICE_PASSWORD": "SYNTHETIC_TEST_ONLY",
    }

    credentials = load_device_credentials(environment)

    assert credentials.port == 22
    assert credentials.device_type == "cisco_ios"


def test_normalize_connection_metadata():

    environment = {
        **SYNTHETIC_ENVIRONMENT,
        "NETSHIELD_DEVICE_HOST": " 192.0.2.10 ",
        "NETSHIELD_DEVICE_PORT": " 2222 ",
        "NETSHIELD_DEVICE_TYPE": " CISCO_IOS ",
        "NETSHIELD_DEVICE_USERNAME": " synthetic-user ",
    }

    credentials = load_device_credentials(environment)

    assert credentials.host == "192.0.2.10"
    assert credentials.port == 2222
    assert credentials.device_type == "cisco_ios"
    assert credentials.username == "synthetic-user"


def test_preserve_password_whitespace():

    password = " SYNTHETIC_TEST_ONLY "

    environment = {
        **SYNTHETIC_ENVIRONMENT,
        "NETSHIELD_DEVICE_PASSWORD": password,
    }

    credentials = load_device_credentials(environment)

    assert credentials.password == password


# Defensive input validation

@pytest.mark.parametrize(
    "key,value",
    [
        ("NETSHIELD_DEVICE_HOST", ""),
        ("NETSHIELD_DEVICE_HOST", "   "),
        ("NETSHIELD_DEVICE_HOST", "invalid host"),
        ("NETSHIELD_DEVICE_USERNAME", ""),
        ("NETSHIELD_DEVICE_USERNAME", "   "),
        ("NETSHIELD_DEVICE_PASSWORD", ""),
        ("NETSHIELD_DEVICE_PASSWORD", "   "),
        ("NETSHIELD_DEVICE_PORT", "invalid"),
        ("NETSHIELD_DEVICE_PORT", ""),
        ("NETSHIELD_DEVICE_PORT", "0"),
        ("NETSHIELD_DEVICE_PORT", "-1"),
        ("NETSHIELD_DEVICE_PORT", "65536"),
        ("NETSHIELD_DEVICE_TYPE", ""),
        ("NETSHIELD_DEVICE_TYPE", "unsupported"),
    ],
)
def test_reject_invalid_connection_settings(key, value):

    environment = {
        **SYNTHETIC_ENVIRONMENT,
        key: value,
    }

    with pytest.raises(ValueError):
        load_device_credentials(environment)


@pytest.mark.parametrize(
    "missing_key",
    [
        "NETSHIELD_DEVICE_HOST",
        "NETSHIELD_DEVICE_USERNAME",
        "NETSHIELD_DEVICE_PASSWORD",
    ],
)
def test_reject_missing_required_settings(missing_key):

    environment = SYNTHETIC_ENVIRONMENT.copy()
    environment.pop(missing_key)

    with pytest.raises(ValueError):
        load_device_credentials(environment)


@pytest.mark.parametrize("port", [1, 65535])
def test_valid_port_boundaries(port):

    environment = {
        **SYNTHETIC_ENVIRONMENT,
        "NETSHIELD_DEVICE_PORT": str(port),
    }

    credentials = load_device_credentials(environment)

    assert credentials.port == port


# Environment integration

def test_load_from_process_environment(monkeypatch):

    for key, value in SYNTHETIC_ENVIRONMENT.items():
        monkeypatch.setenv(key, value)

    credentials = load_device_credentials()

    assert credentials.host == "192.0.2.10"
    assert credentials.port == 22
    assert credentials.device_type == "cisco_ios"
    assert credentials.username == "synthetic-user"
    assert credentials.password == "SYNTHETIC_TEST_ONLY"


def test_reject_empty_environment():

    with pytest.raises(ValueError):
        load_device_credentials({})



# Credential protection

def test_credential_representation_protection():

    credentials = load_device_credentials(
        SYNTHETIC_ENVIRONMENT
    )

    representation = repr(credentials)

    assert "synthetic-user" not in representation
    assert "SYNTHETIC_TEST_ONLY" not in representation
    assert "username=" not in representation
    assert "password=" not in representation


def test_credentials_are_immutable():

    credentials = load_device_credentials(
        SYNTHETIC_ENVIRONMENT
    )

    with pytest.raises(FrozenInstanceError):
        credentials.host = "192.0.2.20"


def test_credentials_not_exposed_in_logs(caplog):

    with caplog.at_level(logging.INFO):
        load_device_credentials(
            SYNTHETIC_ENVIRONMENT
        )

    assert "synthetic-user" not in caplog.text
    assert "SYNTHETIC_TEST_ONLY" not in caplog.text
    assert "[CREDENTIALS_VALIDATED]" in caplog.text


def test_credentials_not_exposed_in_errors(caplog):

    environment = {
        **SYNTHETIC_ENVIRONMENT,
        "NETSHIELD_DEVICE_PORT": "invalid",
    }

    with pytest.raises(ValueError) as error:
        load_device_credentials(environment)

    assert "synthetic-user" not in str(error.value)
    assert "SYNTHETIC_TEST_ONLY" not in str(error.value)
    assert "synthetic-user" not in caplog.text
    assert "SYNTHETIC_TEST_ONLY" not in caplog.text


# Centralized error classification integration

@pytest.mark.parametrize(
    "field, value",
    [
        ("NETSHIELD_DEVICE_HOST", ""),
        ("NETSHIELD_DEVICE_HOST", "invalid host"),
        ("NETSHIELD_DEVICE_USERNAME", ""),
        ("NETSHIELD_DEVICE_PASSWORD", ""),
        ("NETSHIELD_DEVICE_PORT", "invalid"),
        ("NETSHIELD_DEVICE_PORT", "65536"),
        ("NETSHIELD_DEVICE_TYPE", "unsupported"),
    ],
)
def test_credential_failure_classification(
    field,
    value,
):

    from src.network.errors import (
        CredentialValidationError,
        FailureCode,
        classify_failure,
    )

    environment = {
        "NETSHIELD_DEVICE_HOST": "192.0.2.10",
        "NETSHIELD_DEVICE_PORT": "22",
        "NETSHIELD_DEVICE_TYPE": "cisco_ios",
        "NETSHIELD_DEVICE_USERNAME": "synthetic-user",
        "NETSHIELD_DEVICE_PASSWORD": "SYNTHETIC_TEST_ONLY",
    }

    environment[field] = value

    with pytest.raises(
        CredentialValidationError
    ) as captured:

        load_device_credentials(environment)

    assert isinstance(
        captured.value,
        ValueError,
    )

    failure = classify_failure(
        captured.value
    )

    assert (
        failure.code
        == FailureCode.INVALID_CREDENTIALS
    )

    assert failure.retryable is False

    assert (
        "SYNTHETIC_TEST_ONLY"
        not in repr(failure)
    )

    assert (
        "synthetic-user"
        not in repr(failure)
    )
