"""
NetShield - Unified network collection service.
"""

import logging

from pathlib import Path
from typing import Mapping

from src.network.collector import collect_from_file
from src.network.retrieval import collect_from_endpoint
from src.network.logging_security import (
    configure_secure_dependency_logging,
)
from src.network.errors import (
    CollectionRequestError,
    CredentialValidationError,
    classify_failure,
)


logger = logging.getLogger(__name__)


def collect_configuration(
    *,
    mode: str,
    file_path: str | Path | None = None,
    ip_address: str = "192.0.2.10",
    device_type: str = "cisco_ios",
    platform: str = "Cisco IOS",
    environment: Mapping[str, str] | None = None,
    known_hosts_path: str | Path | None = None,
    authorized: bool = False,
) -> dict:
    """Provide a unified collection interface."""

    if mode not in ("offline", "live"):
        raise CollectionRequestError(
            "Unsupported collection mode."
        )

    if mode == "offline":

        if file_path is None:
            raise CollectionRequestError(
                "Configuration file is required."
            )

        record = collect_from_file(
            file_path,
            ip_address=ip_address,
            device_type=device_type,
            platform=platform,
        )

        success = record["collection_status"] == "SUCCESS"

        return {
            "status": record["collection_status"],
            "device_record": record,
            "failure": None if success else {
                "code": "NS-ERR-007",
                "message": "Offline collection failed.",
            },
        }

    if authorized is not True:
        raise CollectionRequestError(
            "Explicit authorization is required."
        )

    configure_secure_dependency_logging()

    try:
        return collect_from_endpoint(
            environment=environment,
            known_hosts_path=known_hosts_path,
            platform=platform,
        )

    except (
        CredentialValidationError,
        CollectionRequestError,
    ) as error:

        failure = classify_failure(error)

        logger.error(
            "[COLLECTION_REQUEST_FAILED] code=%s",
            failure.code.value,
        )

        return {
            "status": "FAILED",
            "device_record": None,
            "failure": {
                "code": failure.code.value,
                "message": failure.message,
            },
        }
