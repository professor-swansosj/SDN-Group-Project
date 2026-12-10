# NetShield - Shared Data Contract

## Version
1.0.0

## Purpose

Establish standardized data structures for communication
between NetShield's collection, analysis, reporting,
and presentation components.

## 1. Device Data Contract

```json
{
    "hostname": "core-router-01",
    "ip_address": "192.0.2.10",
    "device_type": "cisco_ios",
    "platform": "Cisco IOS-XE",
    "collected_at": "2026-12-09T18:00:00Z",
    "collection_status": "SUCCESS",
    "running_config": "SANITIZED EXAMPLE ONLY"
}
```

Allowed collection statuses:
- SUCCESS
- FAILED

If collection fails, running_config must be null.
Failed collections must not be evaluated as compliant.

Raw configurations are sensitive and must not be
committed, logged, or returned to the dashboard.

## 2. Security Finding Contract

```json
{
    "device": "core-router-01",
    "rule_id": "SEC-001",
    "title": "Insecure Remote Access",
    "category": "Access Control",
    "severity": "HIGH",
    "status": "FAIL",
    "evidence": "transport input telnet ssh",
    "recommendation": "Restrict remote access to SSH."
}
```

Allowed severity values:
- CRITICAL
- HIGH
- MEDIUM
- LOW
- INFO

Allowed assessment statuses:
- PASS
- FAIL
- ERROR
- NOT_APPLICABLE

Evidence must be sanitized before being included
in findings, reports, or dashboard responses.

## 3. Assessment Summary Contract

```json
{
    "assessment_id": "assessment-001",
    "device": "core-router-01",
    "timestamp": "2026-12-09T18:00:00Z",
    "total_checks": 3,
    "passed": 1,
    "failed": 2,
    "errors": 0,
    "not_applicable": 0,
    "compliance_percentage": 33.33,
    "findings": []
}
```

The findings array must contain one result per
evaluated rule. The empty array above is a placeholder.

Compliance percentage is calculated as:

passed / (passed + failed) * 100

If passed + failed equals zero, compliance_percentage
must be null.

Errors and non-applicable checks must be reported
separately and must not be treated as passed checks.

## 4. Contract Requirements

- All timestamps use UTC and ISO 8601 formatting.
- All rule identifiers must be unique.
- All findings must follow the standardized schema.
- Credentials must never appear in assessment results.
- Security evidence must be sanitized.
- Missing information must not imply compliance.
- Contract changes must be reviewed by the team.
