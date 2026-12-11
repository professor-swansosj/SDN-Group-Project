"""
NetShield - Network Security Analyzer

SSH trust-store validation and secure
host-key verification settings.
"""

import logging
import os
import stat

from pathlib import Path

from paramiko import HostKeys
from paramiko.ssh_exception import SSHException


logger = logging.getLogger(__name__)


class SSHTrustError(Exception):
    """Represent an SSH trust validation failure."""


def get_known_hosts_path() -> Path:
    """Return the default SSH trust-store location."""

    return Path.home() / ".ssh" / "known_hosts"

def validate_trust_store_filesystem(
    path: Path,
) -> Path:
    """Validate trust-store ownership and path integrity."""

    if ".." in path.parts:
        raise SSHTrustError(
            "SSH trust store path contains unsafe traversal."
        )

    path = path.absolute()

    effective_uid = os.geteuid()

    try:

        metadata = path.lstat()

        if stat.S_ISLNK(metadata.st_mode):
            raise SSHTrustError(
                "SSH trust store must not be a symbolic link."
            )

        if not stat.S_ISREG(metadata.st_mode):
            raise SSHTrustError(
                "SSH trust store is unavailable."
            )

        if metadata.st_uid != effective_uid:
            raise SSHTrustError(
                "SSH trust store has unsafe ownership."
            )

        if metadata.st_nlink != 1:
            raise SSHTrustError(
                "SSH trust store has unsafe hard links."
            )

        if metadata.st_mode & 0o022:
            raise SSHTrustError(
                "SSH trust store has unsafe write permissions."
            )

        for parent in reversed(path.parents):

            parent_metadata = parent.lstat()

            if stat.S_ISLNK(parent_metadata.st_mode):
                raise SSHTrustError(
                    "SSH trust path contains a symbolic link."
                )

            if not stat.S_ISDIR(parent_metadata.st_mode):
                raise SSHTrustError(
                    "SSH trust path contains an invalid directory."
                )

            if parent_metadata.st_uid not in (
                0, effective_uid
            ):
                raise SSHTrustError(
                    "SSH trust directory has unsafe ownership."
                )

            if parent_metadata.st_mode & 0o022:
                raise SSHTrustError(
                    "SSH trust directory has unsafe write permissions."
                )

    except FileNotFoundError:
        raise SSHTrustError(
            "SSH trust store is unavailable."
        ) from None

    except (OSError, ValueError):
        raise SSHTrustError(
            "SSH trust filesystem validation failed."
        ) from None

    logger.info("[SSH_TRUST_FILESYSTEM_VALIDATED]")

    return path



def validate_trust_store(
    known_hosts_path: str | Path | None = None,
) -> Path:
    """Validate the availability of a trusted host-key store."""

    if known_hosts_path is None:
        path = get_known_hosts_path()
    else:
        path = Path(known_hosts_path)

    path = validate_trust_store_filesystem(path)

    try:

        host_keys = HostKeys()
        host_keys.load(str(path))

    except (OSError, SSHException, ValueError):
        raise SSHTrustError(
            "SSH trust store could not be loaded."
        ) from None

    if not host_keys:
        raise SSHTrustError(
            "SSH trust store contains no trusted host keys."
        )

    logger.info("[SSH_TRUST_STORE_VALIDATED]")

    return path


def validate_trusted_host(
    host: str,
    port: int = 22,
    known_hosts_path: str | Path | None = None,
) -> Path:
    """Confirm that a device has a trusted host-key entry."""

    path = validate_trust_store(known_hosts_path)

    host_identifier = (
        host if port == 22 else f"[{host}]:{port}"
    )

    try:
        host_keys = HostKeys()
        host_keys.load(str(path))

        trusted_keys = host_keys.lookup(host_identifier)

    except (OSError, SSHException, ValueError):
        raise SSHTrustError(
            "Trusted host-key lookup failed."
        ) from None

    if not trusted_keys:
        raise SSHTrustError(
            "Device has no trusted SSH host-key entry."
        )

    logger.info("[SSH_TRUSTED_HOST_FOUND]")

    return path


def build_ssh_security_settings(
    host: str,
    port: int = 22,
    known_hosts_path: str | Path | None = None,
) -> dict:
    """Construct strict SSH host-verification settings."""

    path = validate_trusted_host(
        host=host,
        port=port,
        known_hosts_path=known_hosts_path,
    )

    settings = {
        "ssh_strict": True,
        "system_host_keys": False,
        "alt_host_keys": True,
        "alt_key_file": str(path),
    }

    logger.info("[SSH_SECURITY_SETTINGS_CREATED]")

    return settings
