"""Essential NetShield security assessment tests."""

import json

from pathlib import Path

import pytest

from src.network.service import collect_configuration
from src.security.analyzer import analyze_device
from src.security.rules import SECURITY_RULES


FIXTURES = Path(__file__).parent / "fixtures" / "configs"


@pytest.mark.parametrize(
    "filename, statuses, compliance",
    [
        (
            "secure_router.txt",
            ["PASS", "PASS", "PASS"],
            100.0,
        ),
        (
            "insecure_router.txt",
            ["FAIL", "FAIL", "FAIL"],
            0.0,
        ),
        (
            "mixed_router.txt",
            ["PASS", "FAIL", "PASS"],
            66.67,
        ),
        (
            "incomplete_router.txt",
            ["ERROR", "ERROR", "ERROR"],
            None,
        ),
    ],
)
def test_end_to_end_assessment(
    filename,
    statuses,
    compliance,
):

    collection = collect_configuration(
        mode="offline",
        file_path=FIXTURES / filename,
    )

    assessment = analyze_device(
        collection["device_record"]
    )

    assert assessment["total_checks"] == 3

    assert [
        finding["status"]
        for finding in assessment["findings"]
    ] == statuses

    assert assessment["compliance_percentage"] == compliance

    assert assessment["passed"] == statuses.count("PASS")
    assert assessment["failed"] == statuses.count("FAIL")
    assert assessment["errors"] == statuses.count("ERROR")

    assert assessment["not_applicable"] == 0

    assert set(assessment) == {
        "assessment_id",
        "device",
        "timestamp",
        "total_checks",
        "passed",
        "failed",
        "errors",
        "not_applicable",
        "compliance_percentage",
        "findings",
    }

    for finding in assessment["findings"]:

        assert set(finding) == {
            "device",
            "rule_id",
            "title",
            "category",
            "severity",
            "status",
            "evidence",
            "recommendation",
        }


def test_assessment_excludes_sensitive_configuration():

    collection = collect_configuration(
        mode="offline",
        file_path=FIXTURES / "secure_router.txt",
    )

    record = collection["device_record"]

    record["running_config"] = record["running_config"].replace(
        "SYNTHETIC_PLACEHOLDER",
        "SENSITIVE_TEST_MARKER",
    )

    assessment = analyze_device(record)

    serialized = json.dumps(assessment)

    assert "SENSITIVE_TEST_MARKER" not in serialized
    assert "running_config" not in serialized
    assert "SYNTHETIC_PLACEHOLDER" not in serialized


def test_unique_rule_identifiers():

    identifiers = [
        rule.rule_id for rule in SECURITY_RULES
    ]

    assert len(identifiers) == len(set(identifiers))


def test_missing_vty_does_not_imply_compliance():

    assessment = analyze_device({
        "hostname": "test-router",
        "collection_status": "SUCCESS",
        "running_config": "hostname test-router\nend\n",
    })

    assert assessment["passed"] == 0
    assert assessment["errors"] == 2
    assert assessment["failed"] == 1
    assert assessment["compliance_percentage"] == 0.0
