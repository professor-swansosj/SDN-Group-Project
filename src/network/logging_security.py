"""
NetShield - Network Security Analyzer

Dependency logging confidentiality controls.

Initialize explicitly at application startup,
before network operations begin.
"""

import logging


logger = logging.getLogger(__name__)

DEPENDENCY_NAMESPACES = (
    "netmiko",
    "paramiko",
)

class LoggingSecurityError(RuntimeError):
    """Required logging confidentiality controls are absent."""

def is_restricted_dependency_logger(
    name: str,
) -> bool:
    """Identify restricted dependency namespaces."""

    return any(
        name == namespace
        or name.startswith(f"{namespace}.")
        for namespace in DEPENDENCY_NAMESPACES
    )


def configure_secure_dependency_logging() -> None:
    """Isolate dependency logs from application destinations."""

    names = set(DEPENDENCY_NAMESPACES)

    names.update(
        name
        for name in list(
            logging.Logger.manager.loggerDict
        )
        if is_restricted_dependency_logger(name)
    )

    for name in sorted(names):

        dependency_logger = logging.getLogger(name)

        for handler in list(
            dependency_logger.handlers
        ):

            dependency_logger.removeHandler(handler)

        dependency_logger.addHandler(
            logging.NullHandler()
        )

        dependency_logger.propagate = False

        dependency_logger.disabled = True

    logger.info(
        "[DEPENDENCY_LOGGING_PROTECTED]"
    )

def is_dependency_logging_protected() -> bool:
    """Inspect the current dependency logging configuration."""

    for namespace in DEPENDENCY_NAMESPACES:

        dependency = logging.getLogger(namespace)

        if not dependency.disabled:

            return False

        if dependency.propagate:

            return False

        if len(dependency.handlers) != 1:

            return False

        if type(dependency.handlers[0]) is not logging.NullHandler:

            return False

    for name in list(
        logging.Logger.manager.loggerDict
    ):

        if not is_restricted_dependency_logger(name):

            continue

        dependency = logging.getLogger(name)

        if not dependency.propagate and not dependency.handlers:

            return False

        if any(
            type(handler) is not logging.NullHandler
            for handler in dependency.handlers
        ):

            return False

    return True

def require_secure_dependency_logging() -> None:
    """Reject operations when logging protection is absent."""

    if not is_dependency_logging_protected():

        logger.error(
            "[DEPENDENCY_LOGGING_POLICY_VIOLATION]"
        )

        raise LoggingSecurityError(
            "Required dependency logging protection "
            "is not active."
        )

    logger.info(
        "[DEPENDENCY_LOGGING_POLICY_VERIFIED]"
    )
