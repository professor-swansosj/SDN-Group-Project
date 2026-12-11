"""
NetShield - Automated Network Collector Tests

Validates device data normalization, collection behavior,
failure handling, and shared data contract compliance.
"""

import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from src.network.collector import (
    generate_timestamp,
    normalize_ip_address,
    normalize_hostname,
    normalize_configuration,
    build_device_record,
    extract_hostname,
    validate_configuration,
    collect_from_file,
)


FIXTURE_ROOT = Path(__file__).resolve().parent / "fixtures"

DEVICE_METADATA = {
    "hostname": "test-router-01",
    "ip_address": "192.0.2.10",
    "device_type": "cisco_ios",
    "platform": "Cisco IOS-XE",
}

REQUIRED_FIELDS = {
    "hostname",
    "ip_address",
    "device_type",
    "platform",
    "collected_at",
    "collection_status",
    "running_config",
}

# Timestamp and normalization tests

def test_generate_timestamp():
    timestamp = generate_timestamp()

    parsed = datetime.fromisoformat(
        timestamp.replace("Z", "+00:00")
    )

    assert timestamp.endswith("Z")
    assert parsed.utcoffset() == timedelta(0)


@pytest.mark.parametrize(
    "address, expected",
    [
        ("192.0.2.1", "192.0.2.1"),
        (" 192.0.2.1 ", "192.0.2.1"),
        ("2001:0db8:0:0:0:0:0:1", "2001:db8::1"),
    ],
)
def test_normalize_valid_ip(address, expected):
    assert normalize_ip_address(address) == expected


@pytest.mark.parametrize(
    "address",
    ["192.168.1.999", "192.168,1.1", "invalid", "", None],
)
def test_reject_invalid_ip(address):
    with pytest.raises(ValueError):
        normalize_ip_address(address)


def test_normalize_hostname():
    assert normalize_hostname(
        " secure-router-01 "
    ) == "secure-router-01"


@pytest.mark.parametrize(
    "hostname",
    ["", "router 01", "-router", "router-", "router@01", None],
)
def test_reject_invalid_hostname(hostname):
    with pytest.raises(ValueError):
        normalize_hostname(hostname)


def test_normalize_configuration():
    configuration = (
        "hostname test-router\r\n"
        "line vty 0 4  \r\n"
        " login local\r\n"
        " transport input ssh\r\n"
        "end\r\n"
    )

    result = normalize_configuration(configuration)

    assert "\r" not in result
    assert " login local\n" in result
    assert "line vty 0 4\n" in result
    assert result.endswith("end\n")


@pytest.mark.parametrize(
    "configuration",
    ["", "   ", "hostname router\x00", None],
)
def test_reject_invalid_configuration(configuration):
    with pytest.raises(ValueError):
        normalize_configuration(configuration)

# Device data contract tests

def test_successful_device_record():
    record = build_device_record(
        **DEVICE_METADATA,
        collection_status="SUCCESS",
        running_config="hostname test-router-01\nend",
    )

    assert set(record) == REQUIRED_FIELDS
    assert record["collection_status"] == "SUCCESS"
    assert record["running_config"] is not None
    assert record["hostname"] == "test-router-01"


def test_failed_device_record():
    record = build_device_record(
        **DEVICE_METADATA,
        collection_status="FAILED",
        running_config="Incomplete configuration",
    )

    assert set(record) == REQUIRED_FIELDS
    assert record["collection_status"] == "FAILED"
    assert record["running_config"] is None


def test_invalid_collection_status():
    with pytest.raises(ValueError):
        build_device_record(
            **DEVICE_METADATA,
            collection_status="INVALID",
        )


def test_success_without_configuration():
    with pytest.raises(ValueError):
        build_device_record(
            **DEVICE_METADATA,
            collection_status="SUCCESS",
            running_config=None,
        )


def test_extract_hostname():
    configuration = "version 17.9\nhostname router-01\nend"

    assert extract_hostname(configuration) == "router-01"


def test_missing_hostname():
    with pytest.raises(ValueError):
        extract_hostname("version 17.9\nend")


def test_complete_configuration():
    validate_configuration("hostname router-01\nend")


def test_incomplete_configuration():
    with pytest.raises(ValueError):
        validate_configuration("hostname router-01")


# Manifest-driven integration tests

MANIFEST = json.loads(
    (FIXTURE_ROOT / "expected_results.json").read_text(
        encoding="utf-8"
    )
)

DEVICE_ADDRESSES = {
    "TEST-001": "192.0.2.1",
    "TEST-002": "192.0.2.2",
    "TEST-003": "192.0.2.3",
    "TEST-004": "192.0.2.4",
}


@pytest.mark.parametrize(
    "scenario",
    MANIFEST["scenarios"],
    ids=[
        scenario["scenario_id"]
        for scenario in MANIFEST["scenarios"]
    ],
)
def test_manifest_collection(scenario):

    record = collect_from_file(
        FIXTURE_ROOT / scenario["fixture"],
        DEVICE_ADDRESSES[scenario["scenario_id"]],
    )

    assert set(record) == REQUIRED_FIELDS
    assert record["hostname"] == scenario["hostname"]

    assert (
        record["collection_status"]
        == scenario["collection_status"]
    )

    if scenario["collection_status"] == "FAILED":
        assert record["running_config"] is None
    else:
        assert record["running_config"] is not None


# Collection failure and request validation tests

@pytest.mark.parametrize(
    "configuration",
    [
        "",
        "version 17.9\nend\n",
        "hostname router@01\nend\n",
        "hostname router\x00\nend\n",
    ],
)
def test_invalid_configuration_file(tmp_path, configuration):

    path = tmp_path / "invalid.txt"
    path.write_text(configuration, encoding="utf-8")

    record = collect_from_file(path, "192.0.2.10")

    assert record["collection_status"] == "FAILED"
    assert record["running_config"] is None


def test_missing_configuration_file(tmp_path):

    record = collect_from_file(
        tmp_path / "nonexistent.txt",
        "192.0.2.10",
    )

    assert record["collection_status"] == "FAILED"
    assert record["running_config"] is None


def test_invalid_file_encoding(tmp_path):

    path = tmp_path / "invalid_encoding.txt"
    path.write_bytes(b"\xff\xfe\xff")

    record = collect_from_file(path, "192.0.2.10")

    assert record["collection_status"] == "FAILED"
    assert record["running_config"] is None


@pytest.mark.parametrize(
    "request_metadata",
    [
        {"ip_address": "192.0.2.999"},
        {"ip_address": "192.0.2.1", "device_type": ""},
        {"ip_address": "192.0.2.1", "platform": ""},
    ],
)
def test_invalid_collection_request(request_metadata):

    with pytest.raises(ValueError):
        collect_from_file(
            FIXTURE_ROOT / "configs" / "secure_router.txt",
            **request_metadata,
        )

# --------------------------------------------------
# Additional defensive validation tests
# --------------------------------------------------

@pytest.mark.parametrize(
    "invalid_metadata",
    [
        {"device_type": ""},
        {"device_type": None},
        {"platform": ""},
        {"platform": None},
    ],
)
def test_invalid_device_record_metadata(invalid_metadata):

    metadata = {
        **DEVICE_METADATA,
        **invalid_metadata,
    }

    with pytest.raises(ValueError):
        build_device_record(
            **metadata,
            collection_status="SUCCESS",
            running_config="hostname test-router-01\nend",
        )


def test_malformed_hostname_directive():

    configuration = (
        "hostname router unexpected\n"
        "end\n"
    )

    with pytest.raises(ValueError):
        extract_hostname(configuration)


def test_normalize_device_record_metadata():

    record = build_device_record(
        hostname=" test-router-01 ",
        ip_address=" 192.0.2.10 ",
        device_type=" CISCO_IOS ",
        platform=" Cisco IOS-XE ",
        collection_status="SUCCESS",
        running_config="hostname test-router-01\nend",
    )

    assert record["hostname"] == "test-router-01"
    assert record["ip_address"] == "192.0.2.10"
    assert record["device_type"] == "cisco_ios"
    assert record["platform"] == "Cisco IOS-XE"


def test_configuration_not_exposed_in_logs(
    tmp_path, caplog
):
    import logging

    marker = "NETSHIELD_SYNTHETIC_SENSITIVE_MARKER"

    configuration = (
        "hostname test-router-01\n"
        f"! {marker}\n"
        "end\n"
    )

    path = tmp_path / "synthetic.txt"
    path.write_text(configuration, encoding="utf-8")

    with caplog.at_level(logging.INFO):
        record = collect_from_file(
            path,
            "192.0.2.10",
        )

    assert record["collection_status"] == "SUCCESS"
    assert marker in record["running_config"]
    assert marker not in caplog.text
    assert configuration not in caplog.text
    assert "[OFFLINE_COLLECTION_OK]" in caplog.text
