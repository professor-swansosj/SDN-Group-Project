"""
NetShield - Network Security Analyzer

Secure retrieval and validation of network
connection credentials.
"""

import logging
import os

from dataclasses import dataclass, field
from src.network.errors import CredentialValidationError
from src.network.endpoint import (
    EndpointValidationError,
    validate_management_endpoint,
)
from typing import Mapping


logger = logging.getLogger(__name__)


SUPPORTED_DEVICE_TYPES = {"cisco_ios"}


@dataclass(frozen=True)
class DeviceCredentials:
    """Represent validated network connection settings."""

    host: str
    port: int
    device_type: str
    username: str = field(repr=False)
    password: str = field(repr=False)


def load_device_credentials(
    environment: Mapping[str, str] | None = None,
) -> DeviceCredentials:
    """Load connection settings from environment variables."""

    if environment is None:
        environment = os.environ

    host = environment.get(
        "NETSHIELD_DEVICE_HOST", ""
    )

    port_value = environment.get(
        "NETSHIELD_DEVICE_PORT", "22"
    ).strip()

    device_type = environment.get(
        "NETSHIELD_DEVICE_TYPE", "cisco_ios"
    ).strip().lower()

    username = environment.get(
        "NETSHIELD_DEVICE_USERNAME", ""
    ).strip()

    password = environment.get(
        "NETSHIELD_DEVICE_PASSWORD", ""
    )

    try:
        host = validate_management_endpoint(host)
    except EndpointValidationError:
        raise CredentialValidationError(
            "A valid device host is required."
        ) from None

    if not username:
        raise CredentialValidationError("Device username is required.")

    if not password.strip():
        raise CredentialValidationError("Device password is required.")

    try:
        port = int(port_value)

    except ValueError:
        raise CredentialValidationError("Device port must be an integer.") from None

    if not 1 <= port <= 65535:
        raise CredentialValidationError("Device port is outside the valid range.")

    if device_type not in SUPPORTED_DEVICE_TYPES:
        raise CredentialValidationError("Unsupported network device type.")

    credentials = DeviceCredentials(
        host=host,
        port=port,
        device_type=device_type,
        username=username,
        password=password,
    )

    logger.info("[CREDENTIALS_VALIDATED]")

    return credentials
