"""
NetShield - Network Security Analyzer

Network collection and device data normalization.

Builds upon the modular collection concepts introduced
in Jacob Carroll's original Netmiko contribution (046a7ac).
"""

import logging
import re
from datetime import datetime, timezone
from ipaddress import ip_address as validate_ip
from pathlib import Path

logger = logging.getLogger(__name__)

VALID_COLLECTION_STATUSES = {"SUCCESS", "FAILED"}


def generate_timestamp() -> str:
    """Return the current UTC timestamp in ISO 8601 format."""

    return datetime.now(timezone.utc).isoformat(
        timespec="seconds"
    ).replace("+00:00", "Z")

def normalize_ip_address(address: str) -> str:
    """Validate and normalize an IPv4 or IPv6 address"""

    if not isinstance(address, str):
        raise ValueError("IP address must be a string.")

    try:
        return str(validate_ip(address.strip()))

    except ValueError:
        raise ValueError("Invalid device IP address.") from None

def normalize_hostname(hostname: str) -> str:
    """Validate a hostname against the supported MVP format."""

    if not isinstance(hostname, str):
        raise ValueError("Hostname must be a string.")

    hostname = hostname.strip()

    pattern = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"

    if not re.fullmatch(pattern, hostname):
        raise ValueError("Invalid device hostname.")

    return hostname


def normalize_configuration(configuration: str) -> str:
    """Normalize configuration text while preserving indentation."""

    if not isinstance(configuration, str):
        raise ValueError("Configuration must be a string.")

    configuration = configuration.replace("\r\n", "\n")
    configuration = configuration.replace("\r", "\n")

    if not configuration.strip():
        raise ValueError("Configuration cannot be empty.")

    if "\x00" in configuration:
        raise ValueError("Configuration contains null characters.")

    lines = [
        line.rstrip()
        for line in configuration.split("\n")
    ]

    return "\n".join(lines).strip("\n") + "\n"


def build_device_record(
    hostname: str,
    ip_address: str,
    device_type: str,
    platform: str,
    collection_status: str,
    running_config: str | None = None,
) -> dict:

    """Construct a normalized device record."""

    if collection_status not in VALID_COLLECTION_STATUSES:
        raise ValueError("Invalid collection status.")

    hostname = normalize_hostname(hostname)
    ip_address = normalize_ip_address(ip_address)

    if not isinstance(device_type, str) or not device_type.strip():
        raise ValueError("Device type is required.")

    if not isinstance(platform, str) or not platform.strip():
        raise ValueError("Platform is required.")

    if collection_status == "FAILED":
        running_config = None

    else:
        running_config = normalize_configuration(running_config)

    device_record = {
        "hostname": hostname,
        "ip_address": ip_address,
        "device_type": device_type.strip().lower(),
        "platform": platform.strip(),
        "collected_at": generate_timestamp(),
        "collection_status": collection_status,
        "running_config": running_config,
    }

    logger.info(
        "[DEVICE_RECORD_CREATED] status=%s",
        collection_status,
    )

    return device_record


def extract_hostname(configuration: str) -> str:
    """Extract the hostname from a Cisco IOS configuration."""

    for line in configuration.splitlines():
        if line.startswith("hostname "):

            parts = line.split()

            if len(parts) == 2:
                return parts[1]

    raise ValueError("Valid hostname not found in configuration.")

def validate_configuration(configuration: str) -> None:
    """Validate completeness of a synthetic Cisco IOS fixture."""

    configuration = normalize_configuration(configuration)

    extract_hostname(configuration)

    lines = configuration.splitlines()

    if lines[-1] != "end":
        raise ValueError("Configuration is incomplete.")


def collect_from_file(
    file_path: str | Path,
    ip_address: str,
    device_type: str = "cisco_ios",
    platform: str = "Cisco IOS-XE",
) -> dict:
    """Collect and validate a synthetic device configuration."""

    # Validate request metadata before attempting collection.
    ip_address = normalize_ip_address(ip_address)

    if not isinstance(device_type, str) or not device_type.strip():
        raise ValueError("Device type is required.")

    if not isinstance(platform, str) or not platform.strip():
        raise ValueError("Platform is required.")

    path = Path(file_path)
    hostname = "unknown"

    logger.info("[OFFLINE_COLLECTION_START]")

    try:
        configuration = path.read_text(encoding="utf-8")

        configuration = normalize_configuration(configuration)

        hostname = normalize_hostname(
            extract_hostname(configuration)
        )

        validate_configuration(configuration)

        record = build_device_record(
            hostname=hostname,
            ip_address=ip_address,
            device_type=device_type,
            platform=platform,
            collection_status="SUCCESS",
            running_config=configuration,
        )

        logger.info("[OFFLINE_COLLECTION_OK]")

        return record

    except (OSError, ValueError) as error:

        logger.error(
            "[OFFLINE_COLLECTION_FAILED] error_type=%s",
            type(error).__name__,
        )

        return build_device_record(
            hostname=hostname,
            ip_address=ip_address,
            device_type=device_type,
            platform=platform,
            collection_status="FAILED",
            running_config=None,
        )
