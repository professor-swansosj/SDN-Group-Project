"""
NetShield - Network Security Analyzer

Automated tests for secure connection orchestration
and managed SSH session lifecycle.
"""
from netmiko.exceptions import ReadTimeout

from src.network.logging_security import (
    LoggingSecurityError,
    configure_secure_dependency_logging,
    is_dependency_logging_protected,
)

from src.network.errors import (
    ConnectionCleanupError,
    FailureCode,
    classify_failure,
)

import logging

from unittest.mock import MagicMock

import pytest

from netmiko.exceptions import (
    NetmikoTimeoutException,
    NetmikoAuthenticationException,
)

from paramiko import RSAKey, HostKeys
from paramiko.ssh_exception import SSHException

from src.network.connection import (
    build_connection_parameters,
    managed_connection,
)


from src.network.ssh_trust import SSHTrustError


SYNTHETIC_HOST = "192.0.2.10"


# Reusable testing fixtures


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

    handler = MagicMock(
        return_value=connection
    )

    monkeypatch.setattr(
        "src.network.connection.ConnectHandler",
        handler,
    )

    return handler, connection


# Connection parameter validation


def test_connection_identity_parameters(
    environment, trusted_store
):

    parameters = build_connection_parameters(
        environment,
        trusted_store,
    )

    assert parameters["host"] == SYNTHETIC_HOST
    assert parameters["port"] == 22
    assert parameters["device_type"] == "cisco_ios"


def test_connection_credential_parameters(
    environment, trusted_store
):

    parameters = build_connection_parameters(
        environment,
        trusted_store,
    )

    assert parameters["username"] == "synthetic-user"

    assert (
        parameters["password"]
        == "SYNTHETIC_TEST_ONLY"
    )


def test_connection_timeout_parameters(
    environment, trusted_store
):

    parameters = build_connection_parameters(
        environment,
        trusted_store,
    )

    assert parameters["conn_timeout"] == 10
    assert parameters["auth_timeout"] == 10
    assert parameters["banner_timeout"] == 15
    assert parameters["blocking_timeout"] == 20


def test_connection_trust_parameters(
    environment, trusted_store
):

    parameters = build_connection_parameters(
        environment,
        trusted_store,
    )

    assert parameters["ssh_strict"] is True
    assert parameters["system_host_keys"] is False
    assert parameters["alt_host_keys"] is True

    assert (
        parameters["alt_key_file"]
        == str(trusted_store)
    )


def test_connection_security_parameters(
    environment, trusted_store
):

    parameters = build_connection_parameters(
        environment,
        trusted_store,
    )

    assert parameters["auto_connect"] is False
    assert parameters["allow_auto_change"] is False
    assert parameters["allow_agent"] is False
    assert parameters["use_keys"] is False
    assert parameters["session_log"] is None
    assert parameters["session_log_record_writes"] is False
    assert parameters["verbose"] is False


# Security prerequisite enforcement


def test_invalid_credentials_prevent_connection(
    environment, trusted_store, mocked_connection
):

    handler, connection = mocked_connection

    environment["NETSHIELD_DEVICE_PASSWORD"] = ""

    with pytest.raises(ValueError):

        with managed_connection(
            environment,
            trusted_store,
        ):

            pytest.fail("Invalid credentials accepted.")

    handler.assert_not_called()
    connection._open.assert_not_called()


def test_missing_trust_store_prevents_connection(
    environment, tmp_path, mocked_connection
):

    handler, connection = mocked_connection

    missing_store = tmp_path / "missing_known_hosts"

    with pytest.raises(SSHTrustError):

        with managed_connection(
            environment,
            missing_store,
        ):

            pytest.fail("Missing trust store accepted.")

    handler.assert_not_called()
    connection._open.assert_not_called()


def test_unknown_host_prevents_connection(
    environment, trusted_store, mocked_connection
):

    handler, connection = mocked_connection

    environment["NETSHIELD_DEVICE_HOST"] = "192.0.2.99"

    with pytest.raises(SSHTrustError):

        with managed_connection(
            environment,
            trusted_store,
        ):

            pytest.fail("Unknown host accepted.")

    handler.assert_not_called()
    connection._open.assert_not_called()


# Connection lifecycle management


def test_managed_connection_success(
    environment, trusted_store, mocked_connection
):

    handler, simulated_connection = mocked_connection

    with managed_connection(
        environment,
        trusted_store,
    ) as connection:

        assert connection is simulated_connection

        simulated_connection._open.assert_called_once()

        simulated_connection.disconnect.assert_not_called()

    handler.assert_called_once()

    simulated_connection.disconnect.assert_called_once()


def test_connection_handler_receives_secure_settings(
    environment, trusted_store, mocked_connection
):

    handler, connection = mocked_connection

    with managed_connection(
        environment,
        trusted_store,
    ):

        pass

    handler.assert_called_once()

    parameters = handler.call_args.kwargs

    assert parameters["ssh_strict"] is True
    assert parameters["auto_connect"] is False
    assert parameters["session_log"] is None
    assert parameters["allow_auto_change"] is False

    assert (
        parameters["alt_key_file"]
        == str(trusted_store)
    )


# Connection failure handling


@pytest.mark.parametrize(
    "exception_type",
    [
        NetmikoTimeoutException,
        NetmikoAuthenticationException,
        SSHException,
    ],
)
def test_connection_failure_without_retry(
    environment,
    trusted_store,
    mocked_connection,
    exception_type,
):

    handler, connection = mocked_connection

    connection._open.side_effect = exception_type(
        "Synthetic connection failure"
    )

    with pytest.raises(exception_type):

        with managed_connection(
            environment,
            trusted_store,
        ):

            pytest.fail("Failed connection was yielded.")

    handler.assert_called_once()
    connection._open.assert_called_once()
    connection.disconnect.assert_called_once()


def test_connection_constructor_failure(
    environment, trusted_store, mocked_connection
):

    handler, connection = mocked_connection

    handler.side_effect = RuntimeError(
        "Synthetic constructor failure"
    )

    with pytest.raises(
        RuntimeError,
        match="Synthetic constructor failure",
    ):

        with managed_connection(
            environment,
            trusted_store,
        ):

            pytest.fail("Failed constructor was accepted.")

    handler.assert_called_once()
    connection._open.assert_not_called()
    connection.disconnect.assert_not_called()


# Cleanup failure handling

def test_cleanup_failure_is_logged(
    environment,
    trusted_store,
    mocked_connection,
    caplog,
):

    handler, connection = mocked_connection

    connection.disconnect.side_effect = RuntimeError(
        "Synthetic cleanup failure"
    )

    with caplog.at_level(logging.INFO):

        with pytest.raises(
            ConnectionCleanupError
        ) as captured:

            with managed_connection(
                environment,
                trusted_store,
            ):

                pass

    failure = classify_failure(
        captured.value
    )

    assert (
        failure.code
        == FailureCode.CLEANUP_FAILURE
    )

    assert failure.retryable is False

    assert (
        "[CONNECTION_CLEANUP_FAILED]"
        in caplog.text
    )

    assert "code=NS-ERR-009" in caplog.text

    assert "primary_failure=False" in caplog.text

    assert (
        "[CONNECTION_CLEANUP_RETURNED]"
        not in caplog.text
    )

    handler.assert_called_once()

    connection._open.assert_called_once()

    connection.disconnect.assert_called_once()


def test_cleanup_after_operation_failure(
    environment,
    trusted_store,
    mocked_connection,
):

    handler, connection = mocked_connection

    original_error = RuntimeError(
        "Synthetic operation failure"
    )

    with pytest.raises(RuntimeError) as captured:

        with managed_connection(
            environment,
            trusted_store,
        ):

            raise original_error

    assert captured.value is original_error

    handler.assert_called_once()

    connection._open.assert_called_once()

    connection.disconnect.assert_called_once()

def test_cleanup_failure_preserves_original_error(
    environment, trusted_store, mocked_connection
):

    handler, connection = mocked_connection

    connection.disconnect.side_effect = RuntimeError(
        "Synthetic cleanup failure"
    )

    with pytest.raises(
        ValueError,
        match="Original operation failure",
    ):

        with managed_connection(
            environment,
            trusted_store,
        ):

            raise ValueError(
                "Original operation failure"
            )

    connection.disconnect.assert_called_once()


# Logging confidentiality


def test_credentials_not_exposed_in_connection_logs(
    environment,
    trusted_store,
    mocked_connection,
    caplog,
):

    with caplog.at_level(logging.INFO):

        with managed_connection(
            environment,
            trusted_store,
        ):

            pass

    assert "synthetic-user" not in caplog.text
    assert "SYNTHETIC_TEST_ONLY" not in caplog.text

    assert "[CONNECTION_PARAMETERS_VALIDATED]" in caplog.text
    assert "[CONNECTION_START]" in caplog.text
    assert "[CONNECTION_ESTABLISHED]" in caplog.text
    assert "[CONNECTION_CLEANUP_START]" in caplog.text
    assert "[CONNECTION_CLEANUP_RETURNED]" in caplog.text


def test_cleanup_error_details_not_exposed(
    environment,
    trusted_store,
    mocked_connection,
    caplog,
):

    handler, connection = mocked_connection

    marker = "SYNTHETIC_TEST_ONLY"

    connection.disconnect.side_effect = RuntimeError(
        marker
    )

    with caplog.at_level(logging.INFO):

        with pytest.raises(
            ConnectionCleanupError
        ) as captured:

            with managed_connection(
                environment,
                trusted_store,
            ):

                pass

    failure = classify_failure(
        captured.value
    )

    assert marker not in caplog.text

    assert marker not in str(captured.value)

    assert marker not in repr(failure)

    assert (
        str(captured.value)
        == "Connection cleanup reported a failure."
    )

    assert (
        failure.code
        == FailureCode.CLEANUP_FAILURE
    )

    assert "code=NS-ERR-009" in caplog.text

    assert "primary_failure=False" in caplog.text

    assert captured.value.__suppress_context__ is True

    handler.assert_called_once()

    connection.disconnect.assert_called_once()


# --------------------------------------------------
# Advanced connection lifecycle resilience
# --------------------------------------------------

@pytest.mark.parametrize(
    "exception_type, expected_code",
    [
        (
            ReadTimeout,
            FailureCode.COMMAND_TIMEOUT,
        ),
        (
            NetmikoAuthenticationException,
            FailureCode.AUTHENTICATION_FAILURE,
        ),
        (
            NetmikoTimeoutException,
            FailureCode.CONNECTION_FAILURE,
        ),
    ],
)
def test_primary_failure_identity_preserved(
    environment,
    trusted_store,
    mocked_connection,
    caplog,
    exception_type,
    expected_code,
):

    handler, connection = mocked_connection

    original_error = exception_type(
        "SYNTHETIC_PRIMARY_FAILURE"
    )

    connection.disconnect.side_effect = RuntimeError(
        "SYNTHETIC_SECONDARY_FAILURE"
    )

    with caplog.at_level(logging.INFO):

        with pytest.raises(exception_type) as captured:

            with managed_connection(
                environment,
                trusted_store,
            ):

                raise original_error

    assert captured.value is original_error

    failure = classify_failure(captured.value)

    assert failure.code == expected_code

    assert "code=NS-ERR-009" in caplog.text

    assert "primary_failure=True" in caplog.text

    assert "SYNTHETIC_PRIMARY_FAILURE" not in caplog.text

    assert "SYNTHETIC_SECONDARY_FAILURE" not in caplog.text

    handler.assert_called_once()

    connection.disconnect.assert_called_once()


def test_establishment_and_cleanup_failure(
    environment,
    trusted_store,
    mocked_connection,
    caplog,
):

    handler, connection = mocked_connection

    original_error = NetmikoAuthenticationException(
        "SYNTHETIC_AUTHENTICATION_FAILURE"
    )

    connection._open.side_effect = original_error

    connection.disconnect.side_effect = RuntimeError(
        "SYNTHETIC_CLEANUP_FAILURE"
    )

    with caplog.at_level(logging.INFO):

        with pytest.raises(
            NetmikoAuthenticationException
        ) as captured:

            with managed_connection(
                environment,
                trusted_store,
            ):

                pytest.fail(
                    "Connection unexpectedly established."
                )

    assert captured.value is original_error

    assert "[CONNECTION_ESTABLISHED]" not in caplog.text

    assert "code=NS-ERR-009" in caplog.text

    assert "primary_failure=True" in caplog.text

    assert "SYNTHETIC_AUTHENTICATION_FAILURE" not in caplog.text

    assert "SYNTHETIC_CLEANUP_FAILURE" not in caplog.text

    handler.assert_called_once()

    connection._open.assert_called_once()

    connection.disconnect.assert_called_once()


@pytest.mark.parametrize(
    "exception_type",
    [
        KeyboardInterrupt,
        SystemExit,
    ],
)
def test_system_interruption_preserved(
    environment,
    trusted_store,
    mocked_connection,
    caplog,
    exception_type,
):

    handler, connection = mocked_connection

    interruption = exception_type()

    connection.disconnect.side_effect = RuntimeError(
        "SYNTHETIC_CLEANUP_FAILURE"
    )

    with caplog.at_level(logging.INFO):

        with pytest.raises(exception_type) as captured:

            with managed_connection(
                environment,
                trusted_store,
            ):

                raise interruption

    assert captured.value is interruption

    assert "code=NS-ERR-009" in caplog.text

    assert "primary_failure=True" in caplog.text

    assert "SYNTHETIC_CLEANUP_FAILURE" not in caplog.text

    handler.assert_called_once()

    connection.disconnect.assert_called_once()

def test_missing_logging_protection_prevents_connection(
    environment,
    trusted_store,
    mocked_connection,
    caplog,
):
    """Reject connections without logging protection."""

    handler, connection = mocked_connection

    logging.getLogger("netmiko").disabled = False

    assert not is_dependency_logging_protected()

    with caplog.at_level(logging.INFO):

        with pytest.raises(LoggingSecurityError):

            with managed_connection(
                environment=environment,
                known_hosts_path=trusted_store,
            ):

                pytest.fail(
                    "Unprotected connection was permitted."
                )

    handler.assert_not_called()
    connection._open.assert_not_called()
    connection.disconnect.assert_not_called()

    assert (
        "[DEPENDENCY_LOGGING_POLICY_VIOLATION]"
        in caplog.text
    )

    assert "[CONNECTION_START]" not in caplog.text
    assert "[CONNECTION_ESTABLISHED]" not in caplog.text

def test_logging_policy_drift_prevents_connection(
    environment,
    trusted_store,
    mocked_connection,
    caplog,
):
    """Reject connections after logging policy drift."""

    handler, connection = mocked_connection

    dependency = logging.getLogger(
        "paramiko.synthetic.connection_drift"
    )

    unsafe_handler = logging.StreamHandler()

    dependency.addHandler(unsafe_handler)

    try:

        assert not is_dependency_logging_protected()

        with caplog.at_level(logging.INFO):

            with pytest.raises(LoggingSecurityError):

                with managed_connection(
                    environment=environment,
                    known_hosts_path=trusted_store,
                ):

                    pytest.fail(
                        "Connection permitted after policy drift."
                    )

        handler.assert_not_called()
        connection._open.assert_not_called()
        connection.disconnect.assert_not_called()

        assert (
            "[DEPENDENCY_LOGGING_POLICY_VIOLATION]"
            in caplog.text
        )

        assert "[CONNECTION_START]" not in caplog.text

    finally:

        dependency.removeHandler(unsafe_handler)
        unsafe_handler.close()

def test_restored_logging_policy_permits_connection(
    environment,
    trusted_store,
    mocked_connection,
    caplog,
):
    """Permit a new connection after policy restoration."""

    handler, connection = mocked_connection

    logging.getLogger("netmiko").propagate = True

    assert not is_dependency_logging_protected()

    with pytest.raises(LoggingSecurityError):

        with managed_connection(
            environment=environment,
            known_hosts_path=trusted_store,
        ):

            pytest.fail(
                "Connection permitted before restoration."
            )

    handler.assert_not_called()

    configure_secure_dependency_logging()

    assert is_dependency_logging_protected()

    caplog.clear()

    with caplog.at_level(logging.INFO):

        with managed_connection(
            environment=environment,
            known_hosts_path=trusted_store,
        ) as active_connection:

            assert active_connection is connection

    handler.assert_called_once()
    connection._open.assert_called_once()
    connection.disconnect.assert_called_once()

    assert (
        "[DEPENDENCY_LOGGING_POLICY_VERIFIED]"
        in caplog.text
    )

    assert "[CONNECTION_ESTABLISHED]" in caplog.text

    assert (
        "[CONNECTION_CLEANUP_RETURNED]"
        in caplog.text
    )

def test_logging_policy_verified_before_constructor(
    environment,
    trusted_store,
    mocked_connection,
    caplog,
):
    """Verify protection before connection construction."""

    handler, connection = mocked_connection

    def verify_constructor_security(**kwargs):

        assert is_dependency_logging_protected()

        assert (
            "[DEPENDENCY_LOGGING_POLICY_VERIFIED]"
            in caplog.text
        )

        return connection

    handler.side_effect = verify_constructor_security

    with caplog.at_level(logging.INFO):

        with managed_connection(
            environment=environment,
            known_hosts_path=trusted_store,
        ) as active_connection:

            assert active_connection is connection

    handler.assert_called_once()
    connection._open.assert_called_once()
    connection.disconnect.assert_called_once()

    assert caplog.text.index(
        "[DEPENDENCY_LOGGING_POLICY_VERIFIED]"
    ) < caplog.text.index(
        "[CONNECTION_START]"
    )
