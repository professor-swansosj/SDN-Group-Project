"""
NetShield - Network Security Analyzer

Read-only network configuration retrieval,
response validation, and device collection.
"""

import logging
import os

from pathlib import Path
from typing import Mapping

from netmiko.base_connection import BaseConnection

from src.network.errors import (
    CollectionRequestError,
    ConfigurationRetrievalError,
    ConnectionCleanupError,
    classify_failure,
)

from netmiko.exceptions import NetmikoBaseException
from paramiko.ssh_exception import SSHException
from src.network.ssh_trust import SSHTrustError

from src.network.credentials import (
    load_device_credentials,
)

from src.network.connection import (
    managed_connection,
)

from src.network.collector import (
    normalize_ip_address,
    normalize_hostname,
    normalize_configuration,
    extract_hostname,
    validate_configuration,
    build_device_record,
)


logger = logging.getLogger(__name__)


# Configuration retrieval security baseline

APPROVED_COMMAND = "show running-config"

COMMAND_READ_TIMEOUT = 60

MAX_CONFIGURATION_BYTES = 5 * 1024 * 1024


CLI_ERROR_PREFIXES = (
    "% invalid input",
    "% incomplete command",
    "% ambiguous command",
    "% authorization failed",
    "% command authorization failed",
    "% access denied",
    "% permission denied",
    "% unrecognized command",
)

RECOGNIZED_OPERATIONAL_ERRORS = (
    SSHTrustError,
    SSHException,
    NetmikoBaseException,
    ConfigurationRetrievalError,
    ConnectionCleanupError,
    OSError,
)

# Configuration response validation

def validate_retrieved_configuration(
    response: str,
) -> str:
    """Validate a retrieved Cisco IOS configuration."""

    if not isinstance(response, str):

        raise ConfigurationRetrievalError(
            "Configuration response must be text."
        )

    if not response.strip():

        raise ConfigurationRetrievalError(
            "Configuration response is empty."
        )

    if len(response.encode("utf-8")) > MAX_CONFIGURATION_BYTES:

        raise ConfigurationRetrievalError(
            "Configuration exceeds the accepted size limit."
        )

    for line in response.splitlines():

        normalized_line = line.strip().lower()

        if normalized_line.startswith(CLI_ERROR_PREFIXES):

            raise ConfigurationRetrievalError(
                "Device returned a CLI error."
            )

        if "--more--" in normalized_line:

            raise ConfigurationRetrievalError(
                "Configuration response contains pagination."
            )

    try:

        configuration = normalize_configuration(response)

        validate_configuration(configuration)

        normalize_hostname(
            extract_hostname(configuration)
        )

    except ValueError:

        raise ConfigurationRetrievalError(
            "Configuration failed integrity validation."
        ) from None

    logger.info("[RETRIEVED_CONFIGURATION_VALIDATED]")

    return configuration

# Approved command execution


def retrieve_running_configuration(
    connection: BaseConnection,
) -> str:
    """Execute the approved read-only collection command."""

    logger.info("[CONFIGURATION_RETRIEVAL_START]")

    response = connection.send_command(
        APPROVED_COMMAND,
        read_timeout=COMMAND_READ_TIMEOUT,
        strip_prompt=True,
        strip_command=True,
        use_textfsm=False,
        use_ttp=False,
        use_genie=False,
        cmd_verify=True,
    )

    configuration = validate_retrieved_configuration(
        response
    )

    logger.info("[CONFIGURATION_RETRIEVAL_OK]")

    return configuration



# Device collection orchestration

def collect_from_device(
    environment: Mapping[str, str] | None = None,
    known_hosts_path: str | Path | None = None,
    platform: str = "Cisco IOS",
) -> dict:
    """Collect a configuration through a managed SSH session."""

    if environment is None:

        environment = os.environ

    environment = dict(environment)

    credentials = load_device_credentials(environment)

    try:

        ip_address = normalize_ip_address(
            credentials.host
        )

    except ValueError:

        raise CollectionRequestError(
            "A valid device IP address is required."
        ) from None

    if not isinstance(platform, str) or not platform.strip():

        raise CollectionRequestError(
            "Platform is required."
        )

    hostname = "unknown"

    logger.info("[LIVE_COLLECTION_START]")

    try:

        with managed_connection(
            environment=environment,
            known_hosts_path=known_hosts_path,
        ) as connection:

            configuration = retrieve_running_configuration(
                connection
            )

            hostname = normalize_hostname(
                extract_hostname(configuration)
            )

    except RECOGNIZED_OPERATIONAL_ERRORS as error:

        failure = classify_failure(error)

        logger.error(
            "[LIVE_COLLECTION_FAILED] code=%s",
            failure.code.value,
        )

        return build_device_record(
            hostname=hostname,
            ip_address=ip_address,
            device_type=credentials.device_type,
            platform=platform,
            collection_status="FAILED",
            running_config=None,
        )

    record = build_device_record(
        hostname=hostname,
        ip_address=ip_address,
        device_type=credentials.device_type,
        platform=platform,
        collection_status="SUCCESS",
        running_config=configuration,
    )

    logger.info("[LIVE_COLLECTION_OK]")

    return record


def collect_from_endpoint(
    environment: Mapping[str, str] | None = None,
    known_hosts_path: str | Path | None = None,
    platform: str = "Cisco IOS",
) -> dict:
    """Collect from an IP or DNS management endpoint."""

    from src.network.endpoint import (
        PeerAddressError,
        extract_connected_peer_address,
    )

    if environment is None:
        environment = os.environ

    environment = dict(environment)
    credentials = load_device_credentials(environment)

    if not isinstance(platform, str) or not platform.strip():
        raise CollectionRequestError("Platform is required.")

    peer_ip = None

    logger.info("[ENDPOINT_COLLECTION_START]")

    try:
        with managed_connection(
            environment=environment,
            known_hosts_path=known_hosts_path,
        ) as connection:

            peer_ip = extract_connected_peer_address(
                connection
            )

            configuration = retrieve_running_configuration(
                connection
            )

            hostname = normalize_hostname(
                extract_hostname(configuration)
            )

    except PeerAddressError:

        logger.error("[PEER_IDENTIFICATION_FAILED]")

        return {
            "status": "FAILED",
            "device_record": None,
            "failure": {
                "code": "NS-ENDPOINT-006",
                "message": (
                    "Connected peer information "
                    "could not be validated."
                ),
            },
        }

    except RECOGNIZED_OPERATIONAL_ERRORS as error:

        failure = classify_failure(error)

        logger.error(
            "[ENDPOINT_COLLECTION_FAILED] code=%s",
            failure.code.value,
        )

        return {
            "status": "FAILED",
            "device_record": None,
            "failure": {
                "code": failure.code.value,
                "message": failure.message,
                "recommendation": failure.recommendation,
            },
        }

    record = build_device_record(
        hostname=hostname,
        ip_address=peer_ip,
        device_type=credentials.device_type,
        platform=platform,
        collection_status="SUCCESS",
        running_config=configuration,
    )

    logger.info("[ENDPOINT_COLLECTION_OK]")

    return {
        "status": "SUCCESS",
        "device_record": record,
        "failure": None,
    }
