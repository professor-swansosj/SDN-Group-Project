"""
NetShield - Network Security Analyzer

Permanent tests for dependency logging
confidentiality controls.
"""

import io
import logging

import pytest

from src.network.logging_security import (
    DEPENDENCY_NAMESPACES,
    LoggingSecurityError,
    is_restricted_dependency_logger,
    configure_secure_dependency_logging,
    is_dependency_logging_protected,
    require_secure_dependency_logging,
)


LOG_LEVELS = (
    logging.DEBUG,
    logging.INFO,
    logging.WARNING,
    logging.ERROR,
    logging.CRITICAL,
)


RESTRICTED_LOGGERS = (
    "netmiko",
    "netmiko.base_connection",
    "paramiko",
    "paramiko.transport",
)

@pytest.fixture(autouse=True)
def restore_logging_state():
    """Restore dependency logging state after each test."""

    existing_names = set(
        logging.Logger.manager.loggerDict
    )

    names = set(DEPENDENCY_NAMESPACES)

    names.update(
        name
        for name in existing_names
        if is_restricted_dependency_logger(name)
    )

    snapshots = {}

    for name in names:

        dependency = logging.getLogger(name)

        snapshots[name] = {
            "handlers": list(dependency.handlers),
            "filters": list(dependency.filters),
            "level": dependency.level,
            "disabled": dependency.disabled,
            "propagate": dependency.propagate,
        }

    yield

    for name, state in snapshots.items():

        dependency = logging.getLogger(name)

        dependency.handlers = state["handlers"]

        dependency.filters = state["filters"]

        dependency.setLevel(state["level"])

        dependency.disabled = state["disabled"]

        dependency.propagate = state["propagate"]

    current_names = set(
        logging.Logger.manager.loggerDict
    )

    for name in current_names - snapshots.keys():

        if is_restricted_dependency_logger(name):

            dependency = logging.getLogger(name)

            dependency.handlers.clear()

            dependency.filters.clear()

            dependency.setLevel(logging.NOTSET)

            dependency.disabled = False

            dependency.propagate = True

@pytest.mark.parametrize(
    "name, expected",
    [
        ("netmiko", True),
        ("netmiko.base_connection", True),
        ("paramiko", True),
        ("paramiko.transport", True),
        ("paramiko.transport.channel", True),
        ("paramiko_custom", False),
        ("netmiko_custom", False),
        ("src.network.connection", False),
        ("src.network.retrieval", False),
        ("root", False),
    ],
)
def test_dependency_namespace_matching(
    name,
    expected,
):

    assert (
        is_restricted_dependency_logger(name)
        is expected
    )

@pytest.mark.parametrize(
    "name",
    RESTRICTED_LOGGERS,
)
@pytest.mark.parametrize(
    "level",
    LOG_LEVELS,
)
def test_dependency_messages_are_suppressed(
    name,
    level,
    caplog,
):

    dependency = logging.getLogger(name)

    dependency.disabled = False

    dependency.propagate = True

    dependency.setLevel(logging.DEBUG)

    marker = "SYNTHETIC_CONFIDENTIAL_DATA"

    with caplog.at_level(logging.DEBUG):

        dependency.log(level, marker)

        assert marker in caplog.text

        caplog.clear()

        configure_secure_dependency_logging()

        dependency.log(level, marker)

        assert marker not in caplog.text

    assert dependency.disabled is True

    assert dependency.propagate is False

def test_direct_dependency_handler_is_removed():

    dependency = logging.getLogger(
        "paramiko.transport.synthetic_direct"
    )

    dependency.disabled = False

    dependency.setLevel(logging.DEBUG)

    dependency.propagate = False

    buffer = io.StringIO()

    handler = logging.StreamHandler(buffer)

    dependency.addHandler(handler)

    try:

        dependency.error(
            "SYNTHETIC_BEFORE_PROTECTION"
        )

        assert (
            "SYNTHETIC_BEFORE_PROTECTION"
            in buffer.getvalue()
        )

        buffer.seek(0)
        buffer.truncate(0)

        configure_secure_dependency_logging()

        dependency.error(
            "SYNTHETIC_AFTER_PROTECTION"
        )

        assert (
            "SYNTHETIC_AFTER_PROTECTION"
            not in buffer.getvalue()
        )

        assert handler not in dependency.handlers

        assert dependency.disabled is True

        assert dependency.propagate is False

    finally:

        dependency.removeHandler(handler)

        handler.close()

def test_application_logging_is_preserved(caplog):

    application_logger = logging.getLogger(
        "src.network.retrieval"
    )

    with caplog.at_level(logging.INFO):

        configure_secure_dependency_logging()

        application_logger.info(
            "[LIVE_COLLECTION_START]"
        )

        application_logger.error(
            "[LIVE_COLLECTION_FAILED] "
            "code=NS-ERR-006"
        )

    assert (
        "[DEPENDENCY_LOGGING_PROTECTED]"
        in caplog.text
    )

    assert "[LIVE_COLLECTION_START]" in caplog.text

    assert "code=NS-ERR-006" in caplog.text

@pytest.mark.parametrize(
    "name",
    [
        "netmiko_custom",
        "paramiko_custom",
        "src.network.connection",
    ],
)
def test_unrelated_logger_is_not_modified(name):

    unrelated = logging.getLogger(name)

    original_handlers = list(unrelated.handlers)

    original_level = unrelated.level

    original_disabled = unrelated.disabled

    original_propagation = unrelated.propagate

    configure_secure_dependency_logging()

    assert unrelated.handlers == original_handlers

    assert unrelated.level == original_level

    assert unrelated.disabled == original_disabled

    assert unrelated.propagate == original_propagation


@pytest.mark.parametrize(
    "name",
    DEPENDENCY_NAMESPACES,
)
def test_logging_initialization_is_idempotent(name):

    for _ in range(5):

        configure_secure_dependency_logging()

    dependency = logging.getLogger(name)

    assert len(dependency.handlers) == 1

    assert isinstance(
        dependency.handlers[0],
        logging.NullHandler,
    )

    assert dependency.disabled is True

    assert dependency.propagate is False


def test_future_descendant_logger_is_isolated(caplog):

    with caplog.at_level(logging.DEBUG):

        configure_secure_dependency_logging()

        child = logging.getLogger(
            "paramiko.synthetic.future.permanent_test"
        )

        child.setLevel(logging.DEBUG)

        child.disabled = False

        child.propagate = True

        assert not child.handlers

        child.error(
            "SYNTHETIC_FUTURE_LOGGER_DATA"
        )

    assert (
        "SYNTHETIC_FUTURE_LOGGER_DATA"
        not in caplog.text
    )


def test_configured_logging_policy_is_verified():

    configure_secure_dependency_logging()

    assert is_dependency_logging_protected() is True

def test_unprotected_logging_policy_is_detected():

    configure_secure_dependency_logging()

    dependency = logging.getLogger("netmiko")

    dependency.disabled = False

    dependency.propagate = True

    assert is_dependency_logging_protected() is False

@pytest.mark.parametrize(
    "scenario",
    [
        "dependency_enabled",
        "propagation_enabled",
        "required_handler_removed",
        "unsafe_handler_installed",
        "descendant_handler_added",
    ],
)
def test_logging_policy_drift_is_detected(scenario):

    configure_secure_dependency_logging()

    assert is_dependency_logging_protected() is True

    dependency = logging.getLogger("netmiko")

    handler = logging.StreamHandler(io.StringIO())

    try:

        if scenario == "dependency_enabled":

            dependency.disabled = False

        elif scenario == "propagation_enabled":

            dependency.propagate = True

        elif scenario == "required_handler_removed":

            dependency.handlers.clear()

        elif scenario == "unsafe_handler_installed":

            dependency.handlers.clear()

            dependency.addHandler(handler)

        elif scenario == "descendant_handler_added":

            child = logging.getLogger(
                "paramiko.synthetic.policy_drift"
            )

            child.addHandler(handler)

        assert is_dependency_logging_protected() is False

        configure_secure_dependency_logging()

        assert is_dependency_logging_protected() is True

    finally:

        handler.close()

def test_future_descendant_satisfies_logging_policy():

    configure_secure_dependency_logging()

    child = logging.getLogger(
        "paramiko.synthetic.future.verification"
    )

    child.disabled = False

    child.propagate = True

    assert not child.handlers

    assert is_dependency_logging_protected() is True

def test_secure_logging_requirement_is_satisfied(caplog):

    configure_secure_dependency_logging()

    with caplog.at_level(logging.INFO):

        require_secure_dependency_logging()

    assert (
        "[DEPENDENCY_LOGGING_POLICY_VERIFIED]"
        in caplog.text
    )

    assert (
        "[DEPENDENCY_LOGGING_POLICY_VIOLATION]"
        not in caplog.text
    )

def test_insecure_logging_requirement_is_rejected(caplog):

    configure_secure_dependency_logging()

    dependency = logging.getLogger("netmiko")

    dependency.disabled = False

    with caplog.at_level(logging.INFO):

        with pytest.raises(
            LoggingSecurityError
        ) as captured:

            require_secure_dependency_logging()

    assert str(captured.value) == (
        "Required dependency logging protection "
        "is not active."
    )

    assert (
        "[DEPENDENCY_LOGGING_POLICY_VIOLATION]"
        in caplog.text
    )

    assert (
        "[DEPENDENCY_LOGGING_POLICY_VERIFIED]"
        not in caplog.text
    )

def test_logging_policy_violation_is_sanitized(caplog):

    configure_secure_dependency_logging()

    marker = "SYNTHETIC_PRIVATE_LOGGER_DATA"

    dependency = logging.getLogger(
        f"paramiko.synthetic.{marker}"
    )

    handler = logging.StreamHandler(io.StringIO())

    dependency.addHandler(handler)

    try:

        with caplog.at_level(logging.INFO):

            with pytest.raises(
                LoggingSecurityError
            ) as captured:

                require_secure_dependency_logging()

        assert marker not in caplog.text

        assert marker not in str(captured.value)

        assert marker not in repr(captured.value)

        assert (
            "[DEPENDENCY_LOGGING_POLICY_VIOLATION]"
            in caplog.text
        )

    finally:

        dependency.removeHandler(handler)

        handler.close()

@pytest.mark.parametrize(
    "through_ancestor",
    [False, True],
)
def test_last_resort_disclosure_pathway(
    monkeypatch,
    through_ancestor,
):
    """Reject handlerless propagation boundaries."""

    configure_secure_dependency_logging()

    stream = io.StringIO()

    fallback = logging.StreamHandler(stream)
    fallback.setLevel(logging.WARNING)

    monkeypatch.setattr(
        logging,
        "lastResort",
        fallback,
    )

    boundary = logging.getLogger(
        "paramiko.synthetic.fallback_boundary"
    )

    boundary.disabled = False
    boundary.propagate = False
    boundary.handlers.clear()
    boundary.setLevel(logging.DEBUG)

    if through_ancestor:

        emitter = logging.getLogger(
            "paramiko.synthetic.fallback_boundary.child"
        )

        emitter.disabled = False
        emitter.propagate = True
        emitter.handlers.clear()
        emitter.setLevel(logging.DEBUG)

    else:

        emitter = boundary

    marker = "SYNTHETIC_FALLBACK_DISCLOSURE"

    try:

        assert not is_dependency_logging_protected()

        with pytest.raises(LoggingSecurityError):

            require_secure_dependency_logging()

        # Demonstrate why the configuration is unsafe.
        emitter.warning(marker)

        assert marker in stream.getvalue()

        stream.seek(0)
        stream.truncate(0)

        # Restore approved dependency logging protection.
        configure_secure_dependency_logging()

        assert is_dependency_logging_protected()

        emitter.warning(marker)

        assert marker not in stream.getvalue()

    finally:

        fallback.close()

@pytest.mark.parametrize(
    "propagate",
    [False, True],
)
def test_safe_descendant_logging_boundary(
    monkeypatch,
    propagate,
):
    """Accept safe descendant logging configurations."""

    configure_secure_dependency_logging()

    stream = io.StringIO()

    fallback = logging.StreamHandler(stream)
    fallback.setLevel(logging.WARNING)

    monkeypatch.setattr(
        logging,
        "lastResort",
        fallback,
    )

    dependency = logging.getLogger(
        "paramiko.synthetic.safe_boundary"
    )

    dependency.disabled = False
    dependency.propagate = propagate
    dependency.handlers.clear()
    dependency.setLevel(logging.DEBUG)

    if not propagate:

        dependency.addHandler(
            logging.NullHandler()
        )

    try:

        assert is_dependency_logging_protected()

        require_secure_dependency_logging()

        dependency.warning(
            "SYNTHETIC_PROTECTED_DATA"
        )

        assert stream.getvalue() == ""

    finally:

        fallback.close()
