"""
NetShield - Network Security Analyzer

Automated tests for centralized operational
failure classification and diagnostic security.
"""

from dataclasses import FrozenInstanceError, asdict

import json

import pytest

from netmiko.exceptions import (
    NetmikoTimeoutException,
    NetmikoAuthenticationException,
    NetmikoBaseException,
    ReadTimeout,
    ReadException,
)

from paramiko import RSAKey

from paramiko.ssh_exception import (
    SSHException,
    AuthenticationException,
    BadHostKeyException,
    NoValidConnectionsError,
)

from src.network.ssh_trust import SSHTrustError

from src.network.errors import (
    FailureCode,
    FailureInformation,
    FAILURE_CATALOG,
    CollectionRequestError,
    CredentialValidationError,
    ConfigurationRetrievalError,
    ConnectionCleanupError,
    classify_failure,
)


# Primary failure classification

@pytest.mark.parametrize(
    "exception_type, expected_code",
    [
        (
            CollectionRequestError,
            FailureCode.INVALID_REQUEST,
        ),
        (
            CredentialValidationError,
            FailureCode.INVALID_CREDENTIALS,
        ),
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
def test_primary_failure_classification(
    exception_type,
    expected_code,
):

    error = exception_type("Synthetic failure")

    failure = classify_failure(error)

    assert isinstance(failure, FailureInformation)

    assert failure.code == expected_code

    assert failure == FAILURE_CATALOG[expected_code]

# Exception inheritance

def test_host_key_mismatch_classification():

    expected_key = RSAKey.generate(2048)
    received_key = RSAKey.generate(2048)

    error = BadHostKeyException(
        "192.0.2.10",
        received_key,
        expected_key,
    )

    failure = classify_failure(error)

    assert (
        failure.code
        == FailureCode.SSH_TRUST_FAILURE
    )


def test_authentication_exception_classification():

    error = AuthenticationException(
        "Synthetic authentication failure"
    )

    assert (
        classify_failure(error).code
        == FailureCode.AUTHENTICATION_FAILURE
    )


def test_socket_exception_classification():

    error = NoValidConnectionsError({
        ("192.0.2.10", 22): ConnectionRefusedError()
    })

    assert (
        classify_failure(error).code
        == FailureCode.OPERATIONAL_FAILURE
    )


def test_generic_read_exception_classification():

    error = ReadException(
        "Synthetic read failure"
    )

    assert (
        classify_failure(error).code
        == FailureCode.OPERATIONAL_FAILURE
    )


def test_generic_netmiko_exception_classification():

    error = NetmikoBaseException(
        "Synthetic Netmiko failure"
    )

    assert (
        classify_failure(error).code
        == FailureCode.OPERATIONAL_FAILURE
    )


def test_builtin_timeout_classification():

    error = TimeoutError(
        "Synthetic socket timeout"
    )

    assert (
        classify_failure(error).code
        == FailureCode.OPERATIONAL_FAILURE
    )

# Unsupported exception rejection

@pytest.mark.parametrize(
    "exception_type",
    [
        AttributeError,
        KeyError,
        RuntimeError,
        ValueError,
    ],
)
def test_unsupported_exception_rejected(
    exception_type,
):

    error = exception_type(
        "Synthetic programming defect"
    )

    with pytest.raises(
        TypeError,
        match="Unsupported failure classification",
    ):

        classify_failure(error)


# Failure catalog integrity

def test_failure_catalog_completeness():

    assert len(FailureCode) == 10

    assert len(FAILURE_CATALOG) == 10

    assert set(FailureCode) == set(FAILURE_CATALOG)


def test_failure_identifiers_unique():

    identifiers = [
        code.value
        for code in FailureCode
    ]

    assert len(identifiers) == len(set(identifiers))

    assert set(identifiers) == {
        f"NS-ERR-{number:03d}"
        for number in range(1, 11)
    }


def test_catalog_keys_match_failure_codes():

    for code, failure in FAILURE_CATALOG.items():

        assert failure.code == code

        assert isinstance(
            failure,
            FailureInformation,
        )


def test_catalog_diagnostic_fields_complete():

    for failure in FAILURE_CATALOG.values():

        for field in [
            failure.category,
            failure.message,
            failure.recommendation,
        ]:

            assert isinstance(field, str)

            assert field.strip()


# Diagnostic confidentiality

def test_raw_exception_details_excluded():

    marker = "SYNTHETIC_PRIVATE_INFORMATION"

    error = AuthenticationException(marker)

    failure = classify_failure(error)

    assert marker not in repr(failure)

    assert marker not in failure.message

    assert marker not in failure.recommendation

    assert marker not in failure.category


def test_serialized_diagnostic_confidentiality():

    marker = "SYNTHETIC_PRIVATE_CONFIGURATION"

    error = ConfigurationRetrievalError(marker)

    failure = classify_failure(error)

    serialized = json.dumps(
        asdict(failure)
    )

    assert marker not in serialized

    assert "NS-ERR-007" in serialized

    assert set(json.loads(serialized)) == {
        "code",
        "category",
        "message",
        "recommendation",
        "retryable",
    }


def test_exception_message_not_accessed():

    class SensitiveSSHException(SSHException):

        def __str__(self):

            raise AssertionError(
                "Raw exception message was accessed."
            )

    error = SensitiveSSHException(
        "SYNTHETIC_PRIVATE_DATA"
    )

    failure = classify_failure(error)

    assert (
        failure.code
        == FailureCode.SSH_PROTOCOL_FAILURE
    )


# Diagnostic immutability

def test_retry_policy_immutable():

    failure = classify_failure(
        CollectionRequestError("Synthetic failure")
    )

    with pytest.raises(FrozenInstanceError):

        failure.retryable = True


def test_diagnostic_message_immutable():

    failure = classify_failure(
        SSHTrustError("Synthetic failure")
    )

    with pytest.raises(FrozenInstanceError):

        failure.message = "Modified message"


# Automatic retry policy

@pytest.mark.parametrize(
    "code",
    list(FailureCode),
)
def test_automatic_retry_disabled(code):

    failure = FAILURE_CATALOG[code]

    assert failure.retryable is False


# Failure catalog protection

def test_failure_catalog_replacement_blocked():

    code = FailureCode.AUTHENTICATION_FAILURE

    replacement = FailureInformation(
        code=code,
        category="Modified category",
        message="Modified message",
        recommendation="Modified recommendation",
        retryable=True,
    )

    with pytest.raises(TypeError):

        FAILURE_CATALOG[code] = replacement


def test_failure_catalog_deletion_blocked():

    with pytest.raises(TypeError):

        del FAILURE_CATALOG[
            FailureCode.SSH_TRUST_FAILURE
        ]


def test_failure_catalog_insertion_blocked():

    with pytest.raises(TypeError):

        FAILURE_CATALOG["UNAPPROVED_CODE"] = (
            FAILURE_CATALOG[
                FailureCode.OPERATIONAL_FAILURE
            ]
        )
