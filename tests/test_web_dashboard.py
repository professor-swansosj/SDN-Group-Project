"""Essential integrated NetShield application tests."""

import pytest

from src.web.app import create_app


@pytest.fixture
def client():

    app = create_app()
    app.config["TESTING"] = True

    return app.test_client()


def test_dashboard_loads(client):

    response = client.get("/")

    assert response.status_code == 200
    assert b"NETSHIELD" in response.data
    assert b"Security Findings" in response.data
    assert b"66.67%" in response.data

    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Cache-Control"] == "no-store"
    assert "script-src 'none'" in response.headers[
        "Content-Security-Policy"
    ]


@pytest.mark.parametrize(
    "device, score, passed, failed, errors",
    [
        ("secure", 100.0, 3, 0, 0),
        ("mixed", 66.67, 2, 1, 0),
        ("insecure", 0.0, 0, 3, 0),
        ("incomplete", None, 0, 0, 3),
    ],
)
def test_integrated_assessment_api(
    client,
    device,
    score,
    passed,
    failed,
    errors,
):

    response = client.get(
        f"/api/assessment/{device}"
    )

    assert response.status_code == 200

    result = response.get_json()
    assessment = result["assessment"]

    assert assessment["compliance_percentage"] == score
    assert assessment["passed"] == passed
    assert assessment["failed"] == failed
    assert assessment["errors"] == errors

    assert len(assessment["findings"]) == 3

    assert b"running_config" not in response.data
    assert b"SYNTHETIC_PLACEHOLDER" not in response.data


def test_invalid_device_rejected(client):

    response = client.get("/?device=unknown")

    assert response.status_code == 400


def test_arbitrary_file_path_rejected(client):

    response = client.get(
        "/",
        query_string={"device": "../../etc/passwd"},
    )

    assert response.status_code == 400


def test_health_endpoint(client):

    response = client.get("/health")

    assert response.status_code == 200
    assert response.get_json()["status"] == "healthy"
