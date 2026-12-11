"""
NetShield - Network Security Analyzer

Shared testing infrastructure and
security prerequisite fixtures.
"""

import logging
import pytest

from pathlib import Path
from tempfile import TemporaryDirectory

from src.network.logging_security import (
    DEPENDENCY_NAMESPACES,
    configure_secure_dependency_logging,
    is_dependency_logging_protected,
    is_restricted_dependency_logger,
)



@pytest.fixture
def secure_dependency_logging():
    """Establish and restore logging confidentiality controls."""

    names = set(DEPENDENCY_NAMESPACES)

    names.update(
        name
        for name in list(
            logging.Logger.manager.loggerDict
        )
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

    try:
        configure_secure_dependency_logging()

        assert is_dependency_logging_protected()

        yield

    finally:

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

@pytest.hookimpl(tryfirst=True)

def pytest_runtest_call(item):
    """Isolate pytest capture from protected dependency loggers.

    Pytest attaches capture handlers to non-propagating
    loggers during the test call phase.

    Remove only pytest-owned handlers from restricted
    dependency namespaces before test execution.
    """

    if "secure_dependency_logging" not in item.fixturenames:
        return

    logging_plugin = item.config.pluginmanager.get_plugin(
        "logging-plugin"
    )

    if logging_plugin is None:
        return

    capture_handlers = (
        logging_plugin.caplog_handler,
        logging_plugin.report_handler,
        logging_plugin.log_cli_handler,
        logging_plugin.log_file_handler,
    )

    for name, dependency in list(
        logging.Logger.manager.loggerDict.items()
    ):

        if not is_restricted_dependency_logger(name):
            continue

        if not isinstance(dependency, logging.Logger):
            continue

        for handler in list(dependency.handlers):

            if any(
                handler is capture_handler
                for capture_handler in capture_handlers
            ):

                dependency.removeHandler(handler)


@pytest.fixture
def tmp_path():
    """Provide an isolated, protected test directory."""

    with TemporaryDirectory(
        prefix=".netshield-test-",
        dir=Path.home(),
    ) as directory:

        path = Path(directory)

        path.chmod(0o700)

        yield path
