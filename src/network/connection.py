"""
NetShield - Network Security Analyzer

Secure network connection orchestration
and managed SSH session lifecycle.
"""

import logging

from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Mapping

from netmiko import ConnectHandler
from netmiko.base_connection import BaseConnection

from src.network.credentials import (
    load_device_credentials,
)

from src.network.ssh_trust import (
    build_ssh_security_settings,
)

from src.network.errors import (
    ConnectionCleanupError,
    classify_failure,
)

from src.network.logging_security import (
    require_secure_dependency_logging,
)

logger = logging.getLogger(__name__)

# Connection security baseline

CONNECTION_TIMEOUT = 10
AUTHENTICATION_TIMEOUT = 10
BANNER_TIMEOUT = 15
BLOCKING_TIMEOUT = 20



# Secure connection parameter construction


def build_connection_parameters(
    environment: Mapping[str, str] | None = None,
    known_hosts_path: str | Path | None = None,
) -> dict:
    """Construct validated network connection parameters."""

    credentials = load_device_credentials(environment)

    ssh_settings = build_ssh_security_settings(
        host=credentials.host,
        port=credentials.port,
        known_hosts_path=known_hosts_path,
    )

    parameters = {
        "host": credentials.host,
        "port": credentials.port,
        "device_type": credentials.device_type,
        "username": credentials.username,
        "password": credentials.password,

        "conn_timeout": CONNECTION_TIMEOUT,
        "auth_timeout": AUTHENTICATION_TIMEOUT,
        "banner_timeout": BANNER_TIMEOUT,
        "blocking_timeout": BLOCKING_TIMEOUT,

        "use_keys": False,
        "allow_agent": False,

        "session_log": None,
        "session_log_record_writes": False,

        "allow_auto_change": False,
        "verbose": False,
        "auto_connect": False,

        **ssh_settings,
    }

    logger.info("[CONNECTION_PARAMETERS_VALIDATED]")

    return parameters


# Managed connection lifecycle

@contextmanager
def managed_connection(
    environment: Mapping[str, str] | None = None,
    known_hosts_path: str | Path | None = None,
) -> Iterator[BaseConnection]:
    """Establish and manage a validated SSH connection."""

    connection = None
    primary_failure = False

    parameters = build_connection_parameters(
        environment=environment,
        known_hosts_path=known_hosts_path,
    )
    require_secure_dependency_logging()

    logger.info("[CONNECTION_START]")

    try:

        connection = ConnectHandler(**parameters)

        connection._open()

        logger.info("[CONNECTION_ESTABLISHED]")

        yield connection

    except BaseException:

        primary_failure = True

        raise

    finally:

        if connection is not None:

            logger.info("[CONNECTION_CLEANUP_START]")

            try:

                connection.disconnect()

                logger.info(
                    "[CONNECTION_CLEANUP_RETURNED]"
                )

            except Exception:

                cleanup_error = ConnectionCleanupError(
                    "Connection cleanup reported a failure."
                )

                failure = classify_failure(
                    cleanup_error
                )

                logger.error(
                    "[CONNECTION_CLEANUP_FAILED] "
                    "code=%s primary_failure=%s",
                    failure.code.value,
                    primary_failure,
                )

                if not primary_failure:

                    raise cleanup_error from None
