"""
NetShield - Network Security Analyzer

Automated tests for read-only configuration
retrieval and integrated device collection.
"""

import logging

from pathlib import Path
from unittest.mock import MagicMock

from src.network.logging_security import (
    LoggingSecurityError,
    is_dependency_logging_protected,
)

from src.network.errors import (
    CollectionRequestError,
    CredentialValidationError,
    ConfigurationRetrievalError,
    ConnectionCleanupError,
    FailureCode,
    classify_failure,
)

from src.network.ssh_trust import SSHTrustError
from paramiko.ssh_exception import SSHException

import pytest

from netmiko.exceptions import (
    ReadTimeout,
    NetmikoTimeoutException,
    NetmikoAuthenticationException,
)

from paramiko import RSAKey, HostKeys

from src.network.retrieval import (
    validate_retrieved_configuration,
    retrieve_running_configuration,
    collect_from_device,
    ConfigurationRetrievalError,
)


FIXTURE_DIRECTORY = (
    Path(__file__).parent / "fixtures" / "configs"
)

SYNTHETIC_HOST = "192.0.2.10"


# Reusable testing fixtures

def read_fixture(filename):

    return (
        FIXTURE_DIRECTORY / filename
    ).read_text(encoding="utf-8")


@pytest.fixture
def environment():

    return {
        "NETSHIELD_DEVICE_HOST": SYNTHETIC_HOST,
        "NETSHIELD_DEVICE_PORT": "22",
        "NETSHIELD_DEVICE_TYPE": "cisco_ios",
        "NETSHIELD_DEVICE_USERNAME": "synthetic-user",
        "NETSHIELD_DEVICE_PASSWORD": "SYNTHETIC_TEST_ONLY",
    }


@pytest.fixture(scope="module")
def synthetic_key():

    return RSAKey.generate(2048)


@pytest.fixture
def trusted_store(tmp_path, synthetic_key):

    path = tmp_path / "known_hosts"

    host_keys = HostKeys()

    host_keys.add(
        SYNTHETIC_HOST,
        synthetic_key.get_name(),
        synthetic_key,
    )

    host_keys.save(str(path))
    path.chmod(0o600)

    return path


@pytest.fixture(autouse=True)
def mocked_connection(
    monkeypatch,
    secure_dependency_logging,
):

    connection = MagicMock()

    connection.send_command.return_value = read_fixture(
        "secure_router.txt"
    )

    handler = MagicMock(
        return_value=connection
    )

    monkeypatch.setattr(
        "src.network.connection.ConnectHandler",
        handler,
    )

    return handler, connection


# Complete configuration validation

@pytest.mark.parametrize(
    "filename",
    [
        "secure_router.txt",
        "insecure_router.txt",
        "mixed_router.txt",
    ],
)
def test_complete_configuration_accepted(filename):

    response = read_fixture(filename)

    configuration = validate_retrieved_configuration(
        response
    )

    assert configuration.endswith("end\n")


def test_configuration_normalization():

    response = (
        "hostname router-01\r\n"
        "interface GigabitEthernet0/0\r\n"
        " description Internal Network  \r\n"
        "end\r\n"
    )

    configuration = validate_retrieved_configuration(
        response
    )

    assert "\r" not in configuration

    assert (
        "\n description Internal Network\n"
        in configuration
    )

    assert configuration.endswith("end\n")


# Invalid response validation

@pytest.mark.parametrize(
    "response",
    [
        None,
        123,
        {},
        "",
        "   \n",
        "hostname router-01\n\x00\nend",
        "hostname invalid_name\nend",
        "hostname router-01\n--More--\nend",
    ],
)
def test_invalid_response_rejected(response):

    with pytest.raises(ConfigurationRetrievalError):

        validate_retrieved_configuration(response)


@pytest.mark.parametrize(
    "response",
    [
        "% Invalid input detected",
        "% Incomplete command",
        "% Ambiguous command",
        "% Authorization failed",
        "% Command authorization failed",
        "% Access denied",
        "% Permission denied",
        "% Unrecognized command",
    ],
)
def test_cli_error_rejected(response):

    with pytest.raises(
        ConfigurationRetrievalError,
        match="Device returned a CLI error",
    ):

        validate_retrieved_configuration(response)


def test_incomplete_configuration_rejected():

    response = read_fixture(
        "incomplete_router.txt"
    )

    with pytest.raises(ConfigurationRetrievalError):

        validate_retrieved_configuration(response)


# Response size boundaries

def test_configuration_at_size_limit(monkeypatch):

    response = "hostname router-01\nend\n"

    monkeypatch.setattr(
        "src.network.retrieval.MAX_CONFIGURATION_BYTES",
        len(response.encode("utf-8")),
    )

    assert (
        validate_retrieved_configuration(response)
        == response
    )


def test_configuration_above_size_limit(monkeypatch):

    response = "hostname router-01\nend\n"

    monkeypatch.setattr(
        "src.network.retrieval.MAX_CONFIGURATION_BYTES",
        len(response.encode("utf-8")) - 1,
    )

    with pytest.raises(
        ConfigurationRetrievalError,
        match="size limit",
    ):

        validate_retrieved_configuration(response)


def test_size_limit_counts_utf8_bytes(monkeypatch):

    response = (
        "hostname router-01\n"
        "! Café\n"
        "end\n"
    )

    monkeypatch.setattr(
        "src.network.retrieval.MAX_CONFIGURATION_BYTES",
        len(response),
    )

    with pytest.raises(
        ConfigurationRetrievalError,
        match="size limit",
    ):

        validate_retrieved_configuration(response)


# Approved command enforcement

def test_approved_command_parameters(mocked_connection):

    handler, connection = mocked_connection

    retrieve_running_configuration(connection)

    connection.send_command.assert_called_once_with(
        "show running-config",
        read_timeout=60,
        strip_prompt=True,
        strip_command=True,
        use_textfsm=False,
        use_ttp=False,
        use_genie=False,
        cmd_verify=True,
    )


def test_configuration_methods_not_invoked(
    mocked_connection,
):

    handler, connection = mocked_connection

    retrieve_running_configuration(connection)

    connection.send_config_set.assert_not_called()
    connection.config_mode.assert_not_called()
    connection.save_config.assert_not_called()
    connection.enable.assert_not_called()

    assert len(connection.method_calls) == 1


def test_invalid_command_response_rejected(
    mocked_connection,
):

    handler, connection = mocked_connection

    connection.send_command.return_value = (
        "% Authorization failed."
    )

    with pytest.raises(ConfigurationRetrievalError):

        retrieve_running_configuration(connection)

    connection.send_command.assert_called_once()


# Integrated device collection

@pytest.mark.parametrize(
    "filename, expected_hostname",
    [
        (
            "secure_router.txt",
            "secure-router-01",
        ),
        (
            "insecure_router.txt",
            "insecure-router-01",
        ),
        (
            "mixed_router.txt",
            "mixed-router-01",
        ),
    ],
)
def test_integrated_collection_success(
    environment,
    trusted_store,
    mocked_connection,
    filename,
    expected_hostname,
):

    handler, connection = mocked_connection

    connection.send_command.return_value = (
        read_fixture(filename)
    )

    record = collect_from_device(
        environment,
        trusted_store,
    )

    assert record["collection_status"] == "SUCCESS"
    assert record["hostname"] == expected_hostname
    assert record["ip_address"] == SYNTHETIC_HOST
    assert record["device_type"] == "cisco_ios"
    assert record["platform"] == "Cisco IOS"
    assert record["running_config"].endswith("end\n")
    assert record["collected_at"].endswith("Z")

    assert set(record) == {
        "hostname",
        "ip_address",
        "device_type",
        "platform",
        "collected_at",
        "collection_status",
        "running_config",
    }

    handler.assert_called_once()
    connection._open.assert_called_once()
    connection.send_command.assert_called_once()
    connection.disconnect.assert_called_once()


def test_integrated_collection_failure(
    environment,
    trusted_store,
    mocked_connection,
):

    handler, connection = mocked_connection

    connection.send_command.return_value = (
        read_fixture("incomplete_router.txt")
    )

    record = collect_from_device(
        environment,
        trusted_store,
    )

    assert record["collection_status"] == "FAILED"
    assert record["running_config"] is None
    assert record["hostname"] == "unknown"
    assert record["ip_address"] == SYNTHETIC_HOST

    handler.assert_called_once()
    connection.send_command.assert_called_once()
    connection.disconnect.assert_called_once()


def test_collection_uses_process_environment(
    environment,
    trusted_store,
    mocked_connection,
    monkeypatch,
):

    for key, value in environment.items():

        monkeypatch.setenv(key, value)

    record = collect_from_device(
        known_hosts_path=trusted_store,
        platform="Cisco IOS-XE",
    )

    assert record["collection_status"] == "SUCCESS"
    assert record["platform"] == "Cisco IOS-XE"


# Request metadata validation

@pytest.mark.parametrize(
    "host",
    [
        "router.netshield.example",
        "999.999.999.999",
    ],
)
def test_invalid_ip_prevents_collection(
    environment,
    trusted_store,
    mocked_connection,
    host,
):

    handler, connection = mocked_connection

    environment["NETSHIELD_DEVICE_HOST"] = host

    with pytest.raises(ValueError):

        collect_from_device(
            environment,
            trusted_store,
        )

    handler.assert_not_called()
    connection.send_command.assert_not_called()


@pytest.mark.parametrize(
    "platform",
    ["", None],
)
def test_invalid_platform_prevents_collection(
    environment,
    trusted_store,
    mocked_connection,
    platform,
):

    handler, connection = mocked_connection

    with pytest.raises(
        ValueError,
        match="Platform is required",
    ):

        collect_from_device(
            environment,
            trusted_store,
            platform=platform,
        )

    handler.assert_not_called()


# Operational exception propagation

@pytest.mark.parametrize(
    "exception_type, expected_code",
    [
        (
            NetmikoTimeoutException,
            FailureCode.CONNECTION_FAILURE,
        ),
        (
            NetmikoAuthenticationException,
            FailureCode.AUTHENTICATION_FAILURE,
        ),
    ],
)
def test_connection_exception_returns_failed_record(
    environment,
    trusted_store,
    mocked_connection,
    caplog,
    exception_type,
    expected_code,
):

    handler, connection = mocked_connection

    marker = "SYNTHETIC_CONNECTION_FAILURE"

    connection._open.side_effect = exception_type(
        marker
    )

    with caplog.at_level(logging.INFO):

        record = collect_from_device(
            environment,
            trusted_store,
        )

    assert record["collection_status"] == "FAILED"

    assert record["running_config"] is None

    assert record["hostname"] == "unknown"

    assert record["ip_address"] == "192.0.2.10"

    assert (
        f"[LIVE_COLLECTION_FAILED] "
        f"code={expected_code.value}"
        in caplog.text
    )

    assert marker not in caplog.text

    assert marker not in repr(record)

    assert "[LIVE_COLLECTION_OK]" not in caplog.text

    handler.assert_called_once()

    connection._open.assert_called_once()

    connection.send_command.assert_not_called()

    connection.disconnect.assert_called_once()


def test_read_timeout_returns_failed_record(
    environment,
    trusted_store,
    mocked_connection,
    caplog,
):

    handler, connection = mocked_connection

    marker = "SYNTHETIC_COMMAND_TIMEOUT"

    connection.send_command.side_effect = ReadTimeout(
        marker
    )

    with caplog.at_level(logging.INFO):

        record = collect_from_device(
            environment,
            trusted_store,
        )

    assert record["collection_status"] == "FAILED"

    assert record["running_config"] is None

    assert record["hostname"] == "unknown"

    assert (
        "[LIVE_COLLECTION_FAILED] code=NS-ERR-006"
        in caplog.text
    )

    assert marker not in caplog.text

    assert marker not in repr(record)

    assert "[LIVE_COLLECTION_OK]" not in caplog.text

    handler.assert_called_once()

    connection._open.assert_called_once()

    connection.send_command.assert_called_once()

    connection.disconnect.assert_called_once()


# Logging confidentiality

def test_successful_collection_confidentiality(
    environment,
    trusted_store,
    mocked_connection,
    caplog,
):

    with caplog.at_level(logging.INFO):

        record = collect_from_device(
            environment,
            trusted_store,
        )

    assert record["collection_status"] == "SUCCESS"

    assert "SYNTHETIC_PLACEHOLDER" not in caplog.text
    assert "SYNTHETIC_TEST_ONLY" not in caplog.text
    assert "synthetic-user" not in caplog.text

    assert "[LIVE_COLLECTION_START]" in caplog.text
    assert "[CONFIGURATION_RETRIEVAL_START]" in caplog.text
    assert "[RETRIEVED_CONFIGURATION_VALIDATED]" in caplog.text
    assert "[CONFIGURATION_RETRIEVAL_OK]" in caplog.text
    assert "[LIVE_COLLECTION_OK]" in caplog.text


def test_failed_collection_confidentiality(
    environment,
    trusted_store,
    mocked_connection,
    caplog,
):

    handler, connection = mocked_connection

    connection.send_command.return_value = (
        "hostname router-01\n"
        "username admin secret SYNTHETIC_PRIVATE_DATA\n"
        "% Authorization failed\n"
        "end\n"
    )

    with caplog.at_level(logging.INFO):

        record = collect_from_device(
            environment,
            trusted_store,
        )

    assert record["collection_status"] == "FAILED"
    assert record["running_config"] is None

    assert "SYNTHETIC_PRIVATE_DATA" not in caplog.text

    assert "[LIVE_COLLECTION_FAILED]" in caplog.text
    assert "code=NS-ERR-007" in caplog.text
    assert "[LIVE_COLLECTION_OK]" not in caplog.text


# Centralized exception integration

def test_retrieval_exception_identity():

    from src.network.errors import (
        ConfigurationRetrievalError as CentralError,
    )

    assert ConfigurationRetrievalError is CentralError


def test_retrieval_failure_classification():

    from src.network.errors import (
        FailureCode,
        classify_failure,
    )

    with pytest.raises(
        ConfigurationRetrievalError
    ) as captured:

        validate_retrieved_configuration("")

    failure = classify_failure(
        captured.value
    )

    assert (
        failure.code
        == FailureCode.INVALID_CONFIGURATION
    )

    assert failure.retryable is False

# Standardized operational failure records


@pytest.mark.parametrize(
    "exception_type, expected_code",
    [
        (
            SSHTrustError,
            FailureCode.SSH_TRUST_FAILURE,
        ),
        (
            NetmikoAuthenticationException,
            FailureCode.AUTHENTICATION_FAILURE,
        ),
        (
            NetmikoTimeoutException,
            FailureCode.CONNECTION_FAILURE,
        ),
        (
            ReadTimeout,
            FailureCode.COMMAND_TIMEOUT,
        ),
        (
            ConfigurationRetrievalError,
            FailureCode.INVALID_CONFIGURATION,
        ),
        (
            SSHException,
            FailureCode.SSH_PROTOCOL_FAILURE,
        ),
        (
            ConnectionCleanupError,
            FailureCode.CLEANUP_FAILURE,
        ),
        (
            OSError,
            FailureCode.OPERATIONAL_FAILURE,
        ),
    ],
)
def test_standardized_operational_failure_record(
    environment,
    monkeypatch,
    caplog,
    exception_type,
    expected_code,
):

    from unittest.mock import MagicMock

    marker = "SYNTHETIC_PRIVATE_FAILURE"

    managed = MagicMock()

    managed.return_value.__enter__.side_effect = (
        exception_type(marker)
    )

    monkeypatch.setattr(
        "src.network.retrieval.managed_connection",
        managed,
    )

    with caplog.at_level(logging.INFO):

        record = collect_from_device(
            environment=environment
        )

    expected_fields = {
        "hostname",
        "ip_address",
        "device_type",
        "platform",
        "collected_at",
        "collection_status",
        "running_config",
    }

    assert set(record) == expected_fields

    assert record["hostname"] == "unknown"

    assert record["ip_address"] == "192.0.2.10"

    assert record["device_type"] == "cisco_ios"

    assert record["platform"] == "Cisco IOS"

    assert record["collected_at"].endswith("Z")

    assert record["collection_status"] == "FAILED"

    assert record["running_config"] is None

    assert (
        f"[LIVE_COLLECTION_FAILED] "
        f"code={expected_code.value}"
        in caplog.text
    )

    assert marker not in caplog.text

    assert marker not in repr(record)

    assert "SYNTHETIC_TEST_ONLY" not in repr(record)

    assert "[LIVE_COLLECTION_OK]" not in caplog.text

    managed.assert_called_once()

def test_cleanup_failure_discards_configuration(
    environment,
    trusted_store,
    mocked_connection,
    caplog,
):

    handler, connection = mocked_connection

    connection.send_command.return_value = (
        "hostname router-01\n"
        "username admin secret SYNTHETIC_PRIVATE_CONFIG\n"
        "end\n"
    )

    connection.disconnect.side_effect = RuntimeError(
        "SYNTHETIC_PRIVATE_CLEANUP"
    )

    with caplog.at_level(logging.INFO):

        record = collect_from_device(
            environment,
            trusted_store,
        )

    assert record["hostname"] == "router-01"

    assert record["collection_status"] == "FAILED"

    assert record["running_config"] is None

    assert "[CONFIGURATION_RETRIEVAL_OK]" in caplog.text

    assert (
        "[LIVE_COLLECTION_FAILED] code=NS-ERR-009"
        in caplog.text
    )

    assert "[LIVE_COLLECTION_OK]" not in caplog.text

    assert "SYNTHETIC_PRIVATE_CONFIG" not in caplog.text

    assert "SYNTHETIC_PRIVATE_CONFIG" not in repr(record)

    assert "SYNTHETIC_PRIVATE_CLEANUP" not in caplog.text

    handler.assert_called_once()

    connection._open.assert_called_once()

    connection.send_command.assert_called_once()

    connection.disconnect.assert_called_once()

def test_primary_operational_failure_takes_precedence(
    environment,
    trusted_store,
    mocked_connection,
    caplog,
):

    handler, connection = mocked_connection

    connection.send_command.side_effect = ReadTimeout(
        "SYNTHETIC_PRIMARY_FAILURE"
    )

    connection.disconnect.side_effect = RuntimeError(
        "SYNTHETIC_SECONDARY_FAILURE"
    )

    with caplog.at_level(logging.INFO):

        record = collect_from_device(
            environment,
            trusted_store,
        )

    assert record["collection_status"] == "FAILED"

    assert record["running_config"] is None

    assert (
        "[CONNECTION_CLEANUP_FAILED] "
        "code=NS-ERR-009 primary_failure=True"
        in caplog.text
    )

    assert (
        "[LIVE_COLLECTION_FAILED] code=NS-ERR-006"
        in caplog.text
    )

    assert (
        "[LIVE_COLLECTION_FAILED] code=NS-ERR-009"
        not in caplog.text
    )

    assert "SYNTHETIC_PRIMARY_FAILURE" not in caplog.text

    assert "SYNTHETIC_SECONDARY_FAILURE" not in caplog.text

    assert "[LIVE_COLLECTION_OK]" not in caplog.text

    handler.assert_called_once()

    connection.send_command.assert_called_once()

    connection.disconnect.assert_called_once()

@pytest.mark.parametrize(
    "setting, value, platform, expected_error, expected_code",
    [
        (
            "NETSHIELD_DEVICE_HOST",
            "999.999.999.999",
            "Cisco IOS",
            CredentialValidationError,
            FailureCode.INVALID_CREDENTIALS,
        ),
        (
            "NETSHIELD_DEVICE_HOST",
            "192.0.2.10",
            "",
            CollectionRequestError,
            FailureCode.INVALID_REQUEST,
        ),
        (
            "NETSHIELD_DEVICE_PASSWORD",
            "",
            "Cisco IOS",
            CredentialValidationError,
            FailureCode.INVALID_CREDENTIALS,
        ),
    ],
)
def test_preflight_failure_classification(
    environment,
    mocked_connection,
    caplog,
    setting,
    value,
    platform,
    expected_error,
    expected_code,
):

    handler, connection = mocked_connection

    settings = dict(environment)

    settings[setting] = value

    with caplog.at_level(logging.INFO):

        with pytest.raises(expected_error) as captured:

            collect_from_device(
                environment=settings,
                platform=platform,
            )

    failure = classify_failure(captured.value)

    assert failure.code == expected_code

    assert isinstance(captured.value, ValueError)

    assert failure.retryable is False

    assert "[LIVE_COLLECTION_START]" not in caplog.text

    assert "[LIVE_COLLECTION_OK]" not in caplog.text

    handler.assert_not_called()

    connection._open.assert_not_called()

    connection.send_command.assert_not_called()

@pytest.mark.parametrize(
    "exception_type",
    [
        AttributeError,
        RuntimeError,
        KeyboardInterrupt,
        SystemExit,
    ],
)
def test_unexpected_collection_exception_preserved(
    environment,
    trusted_store,
    mocked_connection,
    caplog,
    exception_type,
):

    handler, connection = mocked_connection

    original_error = exception_type(
        "SYNTHETIC_UNEXPECTED_FAILURE"
    )

    connection.send_command.side_effect = original_error

    with caplog.at_level(logging.INFO):

        with pytest.raises(exception_type) as captured:

            collect_from_device(
                environment,
                trusted_store,
            )

    assert captured.value is original_error

    assert "[LIVE_COLLECTION_FAILED]" not in caplog.text

    assert "[LIVE_COLLECTION_OK]" not in caplog.text

    assert "SYNTHETIC_UNEXPECTED_FAILURE" not in caplog.text

    handler.assert_called_once()

    connection._open.assert_called_once()

    connection.send_command.assert_called_once()

    connection.disconnect.assert_called_once()

def test_unprotected_logging_prevents_live_collection(
    environment,
    trusted_store,
    mocked_connection,
    caplog,
):
    """Reject collection without logging protection."""

    handler, connection = mocked_connection

    logging.getLogger("paramiko").disabled = False

    assert not is_dependency_logging_protected()

    with caplog.at_level(logging.INFO):

        with pytest.raises(LoggingSecurityError):

            collect_from_device(
                environment=environment,
                known_hosts_path=trusted_store,
            )

    handler.assert_not_called()
    connection._open.assert_not_called()
    connection.send_command.assert_not_called()
    connection.disconnect.assert_not_called()

    assert (
        "[DEPENDENCY_LOGGING_POLICY_VIOLATION]"
        in caplog.text
    )

    assert "[CONNECTION_START]" not in caplog.text
    assert "[LIVE_COLLECTION_OK]" not in caplog.text
    assert "[LIVE_COLLECTION_FAILED]" not in caplog.text

    assert "SYNTHETIC_TEST_ONLY" not in caplog.text
