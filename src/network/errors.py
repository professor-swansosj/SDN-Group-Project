"""
NetShield - Network Security Analyzer

Centralized operational failure classification
and sanitized diagnostic information.
"""

from dataclasses import dataclass
from types import MappingProxyType
from enum import Enum

from netmiko.exceptions import (
    NetmikoTimeoutException,
    NetmikoBaseException,
    ReadTimeout,
)

from paramiko.ssh_exception import (
    SSHException,
    AuthenticationException,
    BadHostKeyException,
)

from src.network.ssh_trust import SSHTrustError

# Standardized failure identifiers

class FailureCode(str, Enum):

    INVALID_REQUEST = "NS-ERR-001"
    INVALID_CREDENTIALS = "NS-ERR-002"
    SSH_TRUST_FAILURE = "NS-ERR-003"
    AUTHENTICATION_FAILURE = "NS-ERR-004"
    CONNECTION_FAILURE = "NS-ERR-005"
    COMMAND_TIMEOUT = "NS-ERR-006"
    INVALID_CONFIGURATION = "NS-ERR-007"
    SSH_PROTOCOL_FAILURE = "NS-ERR-008"
    CLEANUP_FAILURE = "NS-ERR-009"
    OPERATIONAL_FAILURE = "NS-ERR-010"


# Application-specific exceptions

class CollectionRequestError(ValueError):
    """Represent invalid collection request metadata."""


class CredentialValidationError(ValueError):
    """Represent invalid credential settings."""


class ConfigurationRetrievalError(Exception):
    """Represent an invalid configuration response."""


class ConnectionCleanupError(Exception):
    """Represent an observable connection cleanup failure."""


# Standardized failure information

@dataclass(frozen=True)
class FailureInformation:

    code: FailureCode
    category: str
    message: str
    recommendation: str
    retryable: bool = False


# Approved diagnostic information

FAILURE_CATALOG = MappingProxyType({

    FailureCode.INVALID_REQUEST: FailureInformation(
        code=FailureCode.INVALID_REQUEST,
        category="Invalid collection request",
        message="Collection request metadata is invalid.",
        recommendation=(
            "Verify the device address and platform settings."
        ),
    ),

    FailureCode.INVALID_CREDENTIALS: FailureInformation(
        code=FailureCode.INVALID_CREDENTIALS,
        category="Invalid credential settings",
        message="Required credential settings are invalid.",
        recommendation=(
            "Verify the approved credential configuration."
        ),
    ),

    FailureCode.SSH_TRUST_FAILURE: FailureInformation(
        code=FailureCode.SSH_TRUST_FAILURE,
        category="SSH trust failure",
        message="SSH server identity could not be trusted.",
        recommendation=(
            "Verify the device host key through "
            "an independently trusted source."
        ),
    ),

    FailureCode.AUTHENTICATION_FAILURE: FailureInformation(
        code=FailureCode.AUTHENTICATION_FAILURE,
        category="Authentication failure",
        message="Device authentication was unsuccessful.",
        recommendation=(
            "Verify authorized credentials and account status."
        ),
    ),

    FailureCode.CONNECTION_FAILURE: FailureInformation(
        code=FailureCode.CONNECTION_FAILURE,
        category="Connection failure",
        message="Network connection could not be established.",
        recommendation=(
            "Investigate reachability, SSH availability, "
            "and server identity before reassessment."
        ),
    ),

    FailureCode.COMMAND_TIMEOUT: FailureInformation(
        code=FailureCode.COMMAND_TIMEOUT,
        category="Command read timeout",
        message="The expected command response was not received.",
        recommendation=(
            "Investigate device responsiveness and "
            "command completion behavior."
        ),
    ),

    FailureCode.INVALID_CONFIGURATION: FailureInformation(
        code=FailureCode.INVALID_CONFIGURATION,
        category="Invalid configuration",
        message="Configuration response failed validation.",
        recommendation=(
            "Verify command authorization and "
            "configuration response integrity."
        ),
    ),

    FailureCode.SSH_PROTOCOL_FAILURE: FailureInformation(
        code=FailureCode.SSH_PROTOCOL_FAILURE,
        category="SSH protocol failure",
        message="An SSH protocol operation failed.",
        recommendation=(
            "Investigate SSH compatibility and "
            "secure connection settings."
        ),
    ),

    FailureCode.CLEANUP_FAILURE: FailureInformation(
        code=FailureCode.CLEANUP_FAILURE,
        category="Connection cleanup failure",
        message="Connection cleanup reported a failure.",
        recommendation=(
            "Investigate session termination and "
            "remaining connection resources."
        ),
    ),

    FailureCode.OPERATIONAL_FAILURE: FailureInformation(
        code=FailureCode.OPERATIONAL_FAILURE,
        category="Operational failure",
        message="A recognized operational error occurred.",
        recommendation=(
            "Investigate the affected collection operation."
        ),
    ),
})

# Centralized exception classification

def classify_failure(
    error: Exception,
) -> FailureInformation:
    """Classify recognized errors without exposing raw details."""

    if isinstance(error, CollectionRequestError):

        code = FailureCode.INVALID_REQUEST

    elif isinstance(error, CredentialValidationError):

        code = FailureCode.INVALID_CREDENTIALS

    elif isinstance(
        error,
        (SSHTrustError, BadHostKeyException),
    ):

        code = FailureCode.SSH_TRUST_FAILURE

    elif isinstance(error, AuthenticationException):

        code = FailureCode.AUTHENTICATION_FAILURE

    elif isinstance(error, ReadTimeout):

        code = FailureCode.COMMAND_TIMEOUT

    elif isinstance(error, NetmikoTimeoutException):

        code = FailureCode.CONNECTION_FAILURE

    elif isinstance(error, ConfigurationRetrievalError):

        code = FailureCode.INVALID_CONFIGURATION

    elif isinstance(error, ConnectionCleanupError):

        code = FailureCode.CLEANUP_FAILURE

    elif isinstance(error, SSHException):

        code = FailureCode.SSH_PROTOCOL_FAILURE

    elif isinstance(error, (OSError, NetmikoBaseException)):

        code = FailureCode.OPERATIONAL_FAILURE

    else:

        raise TypeError(
            "Unsupported failure classification."
        ) from None

    return FAILURE_CATALOG[code]
