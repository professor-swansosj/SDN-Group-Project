"""
NetShield - Initial security assessment rules.
"""

from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class SecurityRule:
    """Represent a reusable security assessment rule."""

    rule_id: str
    title: str
    category: str
    severity: str
    recommendation: str
    evaluate: Callable


def evaluate_remote_access(parsed: dict) -> tuple[str, str]:
    """Evaluate SSH-only remote access."""

    vty_lines = parsed["vty_lines"]

    if not vty_lines:
        return "ERROR", "No VTY configuration was identified."

    if all(
        entry["transport"] == ["ssh"]
        for entry in vty_lines
    ):
        return "PASS", "All configured VTY blocks permit SSH only."

    return (
        "FAIL",
        "One or more VTY blocks do not explicitly restrict access to SSH.",
    )


def evaluate_authentication(parsed: dict) -> tuple[str, str]:
    """Evaluate local authentication configuration."""

    vty_lines = parsed["vty_lines"]

    if not vty_lines:
        return "ERROR", "No VTY configuration was identified."

    if (
        parsed["local_account_configured"]
        and all(entry["login_local"] for entry in vty_lines)
    ):
        return (
            "PASS",
            "Local authentication and a secret-based account are configured.",
        )

    return (
        "FAIL",
        "Required local authentication settings are incomplete.",
    )


def evaluate_remote_logging(parsed: dict) -> tuple[str, str]:
    """Evaluate explicit remote logging configuration."""

    if parsed["remote_logging_configured"]:
        return "PASS", "A remote logging host is configured."

    return "FAIL", "No explicit remote logging host was identified."


SECURITY_RULES = (

    SecurityRule(
        rule_id="SEC-001",
        title="Insecure Remote Access",
        category="Access Control",
        severity="HIGH",
        recommendation=(
            "Restrict authorized remote management to SSH "
            "across all configured VTY lines."
        ),
        evaluate=evaluate_remote_access,
    ),

    SecurityRule(
        rule_id="SEC-002",
        title="Inadequate Authentication",
        category="Authentication",
        severity="HIGH",
        recommendation=(
            "Configure approved secret-based local accounts "
            "and consistent local VTY authentication."
        ),
        evaluate=evaluate_authentication,
    ),

    SecurityRule(
        rule_id="SEC-003",
        title="Missing Remote Logging",
        category="Monitoring and Visibility",
        severity="MEDIUM",
        recommendation=(
            "Configure an approved centralized syslog destination."
        ),
        evaluate=evaluate_remote_logging,
    ),
)
