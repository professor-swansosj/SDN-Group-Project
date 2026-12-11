# NetShield User Guide

## Purpose

NetShield transforms network configurations into structured
security findings and actionable remediation recommendations.

## Operating the Dashboard

1. Start the application using the installation guide.
2. Open http://localhost:5001.
3. Select a predefined network device.
4. Select Run Assessment.
5. Review the compliance score and security findings.
6. Review remediation recommendations.

## Security Policies

- SEC-001: Secure remote access using SSH.
- SEC-002: Local authentication configuration.
- SEC-003: Remote logging configuration.

## Expected Assessment Results

| Device | Passed | Failed | Errors | Compliance |
|---|---:|---:|---:|---:|
| Secure | 3 | 0 | 0 | 100% |
| Mixed | 2 | 1 | 0 | 66.67% |
| Insecure | 0 | 3 | 0 | 0% |
| Incomplete | 0 | 0 | 3 | N/A |

## Application API

| Method | Endpoint | Purpose |
|---|---|---|
| GET | / | Dashboard |
| GET | /?device=secure | Selected assessment |
| GET | /api/assessment/secure | Secure device assessment |
| GET | /api/assessment/mixed | Mixed device assessment |
| GET | /api/assessment/insecure | Insecure device assessment |
| GET | /api/assessment/incomplete | Incomplete assessment |
| GET | /health | Application liveness |

Example:

    curl http://localhost:5001/api/assessment/mixed

Assessment responses contain structured findings and
compliance metrics without exposing raw configurations.

## Limitations

Compliance scores reflect the implemented policies rather
than comprehensive organizational security risk.

Incomplete configurations produce assessment errors instead
of being incorrectly classified as compliant.

The current dashboard uses synthetic offline configurations.
External live-device validation remains deferred pending
independent SSH host-key verification.
