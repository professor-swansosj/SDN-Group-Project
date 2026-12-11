"""
NetShield - Network security assessment engine.
"""

import logging

from uuid import uuid4

from src.network.collector import (
    generate_timestamp,
    normalize_hostname,
)
from src.security.parser import parse_configuration
from src.security.rules import SECURITY_RULES


logger = logging.getLogger(__name__)


def analyze_device(device_record: dict) -> dict:
    """Evaluate a collected device configuration."""

    hostname = normalize_hostname(
        device_record.get("hostname", "unknown")
    )

    logger.info("[SECURITY_ASSESSMENT_START]")

    parsed = None

    if device_record.get("collection_status") == "SUCCESS":

        try:
            parsed = parse_configuration(
                device_record.get("running_config")
            )

        except (ValueError, TypeError):

            logger.warning(
                "[ASSESSMENT_CONFIGURATION_INVALID]"
            )

    findings = []

    for rule in SECURITY_RULES:

        if parsed is None:

            status = "ERROR"
            evidence = (
                "A valid collected configuration is unavailable."
            )

        else:

            status, evidence = rule.evaluate(parsed)

        finding = {
            "device": hostname,
            "rule_id": rule.rule_id,
            "title": rule.title,
            "category": rule.category,
            "severity": rule.severity,
            "status": status,
            "evidence": evidence,
            "recommendation": rule.recommendation,
        }

        findings.append(finding)

        logger.info(
            "[SECURITY_RULE_EVALUATED] rule=%s status=%s",
            rule.rule_id,
            status,
        )

    passed = sum(
        finding["status"] == "PASS"
        for finding in findings
    )

    failed = sum(
        finding["status"] == "FAIL"
        for finding in findings
    )

    errors = sum(
        finding["status"] == "ERROR"
        for finding in findings
    )

    not_applicable = sum(
        finding["status"] == "NOT_APPLICABLE"
        for finding in findings
    )

    evaluated = passed + failed

    compliance = (
        round(passed / evaluated * 100, 2)
        if evaluated
        else None
    )

    assessment = {
        "assessment_id": str(uuid4()),
        "device": hostname,
        "timestamp": generate_timestamp(),
        "total_checks": len(findings),
        "passed": passed,
        "failed": failed,
        "errors": errors,
        "not_applicable": not_applicable,
        "compliance_percentage": compliance,
        "findings": findings,
    }

    logger.info("[SECURITY_ASSESSMENT_COMPLETE]")

    return assessment
