"""
NetShield - Network Security Analyzer

Automated tests for SSH trust-store validation
and strict host-key verification settings.
"""

import logging
import os
import stat

from pathlib import Path
from types import SimpleNamespace

import pytest

from paramiko import HostKeys, RSAKey
from paramiko.ssh_exception import SSHException

from src.network.ssh_trust import (
    SSHTrustError,
    get_known_hosts_path,
    validate_trust_store,
    validate_trust_store_filesystem,
    validate_trusted_host,
    build_ssh_security_settings,
)


SYNTHETIC_HOST = "192.0.2.10"
UNKNOWN_HOST = "192.0.2.99"



# Reusable synthetic test fixtures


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


# Trust-store location and availability

def test_default_known_hosts_path():

    expected = Path.home() / ".ssh" / "known_hosts"

    assert get_known_hosts_path() == expected


def test_validate_default_trust_store(
    monkeypatch, trusted_store
):

    monkeypatch.setattr(
        "src.network.ssh_trust.get_known_hosts_path",
        lambda: trusted_store,
    )

    assert validate_trust_store() == trusted_store


def test_reject_missing_trust_store(tmp_path):

    path = tmp_path / "missing_known_hosts"

    with pytest.raises(
        SSHTrustError,
        match="unavailable",
    ):
        validate_trust_store(path)


def test_reject_directory_as_trust_store(tmp_path):

    with pytest.raises(
        SSHTrustError,
        match="unavailable",
    ):
        validate_trust_store(tmp_path)


def test_reject_empty_trust_store(tmp_path):

    path = tmp_path / "known_hosts"

    path.touch()
    path.chmod(0o600)

    with pytest.raises(
        SSHTrustError,
        match="no trusted host keys",
    ):
        validate_trust_store(path)


# Trust-store permission validation


@pytest.mark.parametrize(
    "permissions",
    [0o620, 0o602, 0o666, 0o777],
)
def test_reject_unsafe_write_permissions(
    trusted_store, permissions
):

    trusted_store.chmod(permissions)

    with pytest.raises(
        SSHTrustError,
        match="unsafe write permissions",
    ):
        validate_trust_store(trusted_store)


@pytest.mark.parametrize(
    "permissions",
    [0o400, 0o600, 0o644],
)
def test_accept_safe_write_permissions(
    trusted_store, permissions
):

    trusted_store.chmod(permissions)

    assert validate_trust_store(
        trusted_store
    ) == trusted_store


# Trust-store loading and failure handling


def test_validate_populated_trust_store(trusted_store):

    assert validate_trust_store(
        trusted_store
    ) == trusted_store


def test_accept_string_path(trusted_store):

    assert validate_trust_store(
        str(trusted_store)
    ) == trusted_store


@pytest.mark.parametrize(
    "exception_type",
    [OSError, SSHException, ValueError],
)
def test_handle_trust_store_loading_failure(
    monkeypatch, trusted_store, exception_type
):

    def failed_load(self, filename):

        raise exception_type("Synthetic loading failure")

    monkeypatch.setattr(
        HostKeys,
        "load",
        failed_load,
    )

    with pytest.raises(
        SSHTrustError,
        match="could not be loaded",
    ):
        validate_trust_store(trusted_store)


# Trusted device identification


def test_accept_trusted_host(trusted_store):

    assert validate_trusted_host(
        SYNTHETIC_HOST,
        known_hosts_path=trusted_store,
    ) == trusted_store


def test_reject_unknown_host(trusted_store):

    with pytest.raises(
        SSHTrustError,
        match="no trusted SSH host-key entry",
    ):
        validate_trusted_host(
            UNKNOWN_HOST,
            known_hosts_path=trusted_store,
        )


def test_accept_nonstandard_ssh_port(
    trusted_store, synthetic_key
):

    host_keys = HostKeys()

    host_keys.add(
        f"[{SYNTHETIC_HOST}]:2222",
        synthetic_key.get_name(),
        synthetic_key,
    )

    host_keys.save(str(trusted_store))

    assert validate_trusted_host(
        SYNTHETIC_HOST,
        port=2222,
        known_hosts_path=trusted_store,
    ) == trusted_store


def test_reject_untrusted_port(trusted_store):

    with pytest.raises(
        SSHTrustError,
        match="no trusted SSH host-key entry",
    ):
        validate_trusted_host(
            SYNTHETIC_HOST,
            port=2222,
            known_hosts_path=trusted_store,
        )


@pytest.mark.parametrize(
    "exception_type",
    [OSError, SSHException, ValueError],
)
def test_handle_host_lookup_failure(
    monkeypatch, trusted_store, exception_type
):

    def failed_lookup(self, hostname):

        raise exception_type("Synthetic lookup failure")

    monkeypatch.setattr(
        "src.network.ssh_trust.validate_trust_store",
        lambda path: trusted_store,
    )

    monkeypatch.setattr(
        HostKeys,
        "lookup",
        failed_lookup,
    )

    with pytest.raises(
        SSHTrustError,
        match="lookup failed",
    ):
        validate_trusted_host(
            SYNTHETIC_HOST,
            known_hosts_path=trusted_store,
        )


# Strict SSH security settings


def test_build_strict_ssh_settings(trusted_store):

    settings = build_ssh_security_settings(
        SYNTHETIC_HOST,
        known_hosts_path=trusted_store,
    )

    assert settings == {
        "ssh_strict": True,
        "system_host_keys": False,
        "alt_host_keys": True,
        "alt_key_file": str(trusted_store),
    }


def test_reject_settings_for_unknown_host(trusted_store):

    with pytest.raises(SSHTrustError):

        build_ssh_security_settings(
            UNKNOWN_HOST,
            known_hosts_path=trusted_store,
        )


# Local host-key comparison


def test_matching_host_key(
    trusted_store, synthetic_key
):

    host_keys = HostKeys(str(trusted_store))

    assert host_keys.check(
        SYNTHETIC_HOST,
        synthetic_key,
    )


def test_mismatched_host_key(trusted_store):

    different_key = RSAKey.generate(2048)

    host_keys = HostKeys(str(trusted_store))

    assert not host_keys.check(
        SYNTHETIC_HOST,
        different_key,
    )


# Logging protection


def test_host_key_not_exposed_in_logs(
    trusted_store, synthetic_key, caplog
):

    with caplog.at_level(logging.INFO):

        build_ssh_security_settings(
            SYNTHETIC_HOST,
            known_hosts_path=trusted_store,
        )

    assert synthetic_key.get_base64() not in caplog.text
    assert SYNTHETIC_HOST not in caplog.text

    assert "[SSH_TRUST_STORE_VALIDATED]" in caplog.text
    assert "[SSH_TRUSTED_HOST_FOUND]" in caplog.text
    assert "[SSH_SECURITY_SETTINGS_CREATED]" in caplog.text

# Trust-store filesystem security regression tests


def test_reject_symbolic_link_trust_store(
    trusted_store,
):

    linked_store = (
        trusted_store.parent / "linked_store"
    )

    linked_store.symlink_to(trusted_store)

    with pytest.raises(
        SSHTrustError,
        match="must not be a symbolic link",
    ):
        validate_trust_store(linked_store)


def test_reject_multiply_linked_trust_store(
    trusted_store,
):

    linked_store = (
        trusted_store.parent / "hard_link_store"
    )

    os.link(trusted_store, linked_store)

    with pytest.raises(
        SSHTrustError,
        match="unsafe hard links",
    ):
        validate_trust_store(trusted_store)


def test_reject_nonregular_trust_store(tmp_path):

    fifo = tmp_path / "trust_store_fifo"

    os.mkfifo(fifo, mode=0o600)

    with pytest.raises(
        SSHTrustError,
        match="unavailable",
    ):
        validate_trust_store(fifo)

@pytest.mark.parametrize(
    "permissions",
    [0o770, 0o707, 0o777],
)
def test_reject_unsafe_trust_directory_permissions(
    trusted_store, permissions
):

    directory = trusted_store.parent

    directory.chmod(permissions)

    try:

        with pytest.raises(
            SSHTrustError,
            match="directory has unsafe write permissions",
        ):
            validate_trust_store(trusted_store)

    finally:
        directory.chmod(0o700)


def test_reject_symbolic_link_trust_directory(
    trusted_store,
):

    root = trusted_store.parent

    real_directory = root / "real_directory"
    real_directory.mkdir(mode=0o700)

    real_store = real_directory / "known_hosts"

    trusted_store.rename(real_store)

    linked_directory = root / "linked_directory"

    linked_directory.symlink_to(
        real_directory,
        target_is_directory=True,
    )

    with pytest.raises(
        SSHTrustError,
        match="path contains a symbolic link",
    ):
        validate_trust_store(
            linked_directory / "known_hosts"
        )


def test_reject_unsafe_indirect_trust_ancestor(
    trusted_store,
):

    root = trusted_store.parent

    intermediate = root / "intermediate"
    intermediate.mkdir(mode=0o700)

    protected = intermediate / "protected"
    protected.mkdir(mode=0o700)

    nested_store = protected / "known_hosts"

    trusted_store.rename(nested_store)

    intermediate.chmod(0o777)

    try:

        with pytest.raises(
            SSHTrustError,
            match="directory has unsafe write permissions",
        ):
            validate_trust_store(nested_store)

    finally:
        intermediate.chmod(0o700)

@pytest.mark.parametrize(
    "target",
    ["file", "directory"],
)
def test_reject_unsafe_trust_ownership(
    trusted_store, monkeypatch, target
):

    original_lstat = Path.lstat

    selected_path = (
        trusted_store
        if target == "file"
        else trusted_store.parent
    )

    def simulated_lstat(path, *args, **kwargs):

        metadata = original_lstat(
            path, *args, **kwargs
        )

        if path != selected_path:
            return metadata

        return SimpleNamespace(
            st_mode=metadata.st_mode,
            st_uid=os.geteuid() + 10000,
            st_nlink=metadata.st_nlink,
        )

    with monkeypatch.context() as patch:

        patch.setattr(
            Path,
            "lstat",
            simulated_lstat,
        )

        with pytest.raises(
            SSHTrustError,
            match="unsafe ownership",
        ):
            validate_trust_store(trusted_store)


def test_relative_trust_path_returns_absolute_path(
    trusted_store, monkeypatch
):

    monkeypatch.chdir(trusted_store.parent)

    result = validate_trust_store(
        Path("known_hosts")
    )

    assert result.is_absolute()
    assert result == trusted_store


def test_reject_trust_path_traversal(
    trusted_store,
):

    traversal_path = (
        trusted_store.parent
        / ".."
        / trusted_store.parent.name
        / trusted_store.name
    )

    with pytest.raises(
        SSHTrustError,
        match="unsafe traversal",
    ):
        validate_trust_store(traversal_path)


def test_reject_invalid_trust_ancestor_type(
    trusted_store, monkeypatch
):

    original_lstat = Path.lstat

    def simulated_lstat(path, *args, **kwargs):

        metadata = original_lstat(
            path, *args, **kwargs
        )

        if path != trusted_store.parent:
            return metadata

        return SimpleNamespace(
            st_mode=stat.S_IFREG | 0o600,
            st_uid=metadata.st_uid,
            st_nlink=1,
        )

    with monkeypatch.context() as patch:

        patch.setattr(
            Path,
            "lstat",
            simulated_lstat,
        )

        with pytest.raises(
            SSHTrustError,
            match="invalid directory",
        ):
            validate_trust_store(trusted_store)


@pytest.mark.parametrize(
    "exception_type",
    [PermissionError, OSError, ValueError],
)
def test_trust_filesystem_failure_is_sanitized(
    trusted_store, monkeypatch,
    caplog, exception_type
):

    original_lstat = Path.lstat

    sensitive_marker = (
        "SYNTHETIC_SENSITIVE_FILESYSTEM_DETAIL"
    )

    def simulated_lstat(path, *args, **kwargs):

        if path == trusted_store:
            raise exception_type(sensitive_marker)

        return original_lstat(
            path, *args, **kwargs
        )

    with monkeypatch.context() as patch:

        patch.setattr(
            Path,
            "lstat",
            simulated_lstat,
        )

        with pytest.raises(
            SSHTrustError,
            match="filesystem validation failed",
        ) as error:

            validate_trust_store(trusted_store)

    assert sensitive_marker not in str(error.value)
    assert sensitive_marker not in caplog.text

def test_unsafe_trust_store_prevents_key_loading(
    trusted_store, monkeypatch
):

    linked_store = (
        trusted_store.parent / "linked_store"
    )

    linked_store.symlink_to(trusted_store)

    load_attempts = []

    def unexpected_load(*args, **kwargs):

        load_attempts.append(True)

        pytest.fail(
            "Unsafe trust store reached host-key loading."
        )

    monkeypatch.setattr(
        HostKeys,
        "load",
        unexpected_load,
    )

    with pytest.raises(
        SSHTrustError,
        match="must not be a symbolic link",
    ):
        validate_trust_store(linked_store)

    assert not load_attempts
