# NetShield — System Architecture

Version: 1.0.0

## 1. Architectural Philosophy

NetShield follows a modular architecture that separates network communication, security analysis, data presentation, and integration testing.

This separation of responsibilities enables independent development, simplifies troubleshooting, and reduces unnecessary dependencies between application components.

## 2. Logical Architecture

```text
Authorized Network Device
          |
          | SSH / Read-Only Commands
          v
    Network Collector
          |
          | Device Data Contract
          v
    Security Analyzer
          |
          | Security Finding Contract
          v
    Assessment Summary
          |
          v
      Web Dashboard
```

## 3. Component Responsibilities

### Network Collection Layer

Location: `src/network/`

Responsibilities:

- Establish authorized SSH connections.
- Verify device identity using trusted SSH host keys.
- Retrieve supported device configuration information.
- Handle connection and authentication failures.
- Produce standardized device data.
- Protect sensitive configuration information.

### Security Analysis Layer

Location: `src/security/`

Responsibilities:

- Evaluate device configurations against defined security rules.
- Classify findings by severity and assessment status.
- Generate sanitized supporting evidence.
- Provide actionable remediation recommendations.
- Calculate compliance metrics using the shared data contract.

### Presentation Layer

Location: `src/web/`

Responsibilities:

- Present assessment summaries.
- Display security findings and severity classifications.
- Communicate remediation recommendations.
- Distinguish failed assessments from successful assessments.
- Prevent exposure of credentials and raw sensitive configurations.

### Integration and Testing Layer

Location: `tests/`

Responsibilities:

- Validate individual component functionality.
- Verify shared data contract compliance.
- Test component interoperability.
- Evaluate failure handling and security controls.
- Support repeatable application validation.

## 4. Initial Security Rule Catalog

| Rule ID | Security Rule | Category | Severity |
|---|---|---|---|
| SEC-001 | Insecure Remote Access | Access Control | HIGH |
| SEC-002 | Inadequate Authentication | Authentication | HIGH |
| SEC-003 | Missing Remote Logging | Monitoring and Visibility | MEDIUM |

These rules represent the proposed initial assessment scope. Additional rules may be introduced as the application matures.

## 5. Development Environment Architecture

```text
Microsoft Python Base Image
            |
     Custom Dockerfile
            |
  System Dependency Remediation
            |
    Development Container
            |
   Automated Setup Script
            |
 Isolated Python Environment
            |
  Automated Security Validation
```

## 6. Security Design Principles

- Least privilege.
- Defense in depth.
- Secure configuration management.
- Authorized, read-only network collection.
- Separation of responsibilities.
- Sensitive data minimization.
- Meaningful error handling and logging.
- Repeatable security validation.

## 7. Failure Handling

Collection failures must never be interpreted as evidence of device compliance.

The application must distinguish between successful collection, failed collection, failed security checks, evaluation errors, and checks that are not applicable.

Security evidence must be sanitized before presentation or persistence.

## 8. Future Architectural Considerations

Potential future enhancements include:

- Multi-vendor network device support.
- API-driven configuration collection.
- Scheduled security assessments.
- Historical configuration comparisons.
- Expanded security rule libraries.
- Centralized security reporting.
- Role-based access control.
- Continuous integration and automated security testing.

These capabilities are outside the initial implementation scope unless explicitly approved by the development team.

## Security Controls and Operational Requirements

The detailed security control register, mandatory
application startup requirements, failure-handling
policies, validation evidence and residual risks
are maintained in:

[Security Controls and Operational Requirements](security_controls.md)

Network collection must not proceed unless all
applicable security prerequisites are satisfied.


## Final MVP Implementation

Technically accepted December 11, 2026, at commit 2dcaadb.

| Component | Implementation |
|---|---|
| Network collection | src/network/collector.py |
| Unified collection service | src/network/service.py |
| Connection lifecycle | src/network/connection.py |
| Configuration retrieval | src/network/retrieval.py |
| Credential management | src/network/credentials.py |
| SSH trust | src/network/ssh_trust.py |
| Endpoint validation | src/network/endpoint.py |
| Operational errors | src/network/errors.py |
| Logging security | src/network/logging_security.py |
| Configuration parser | src/security/parser.py |
| Security rules | src/security/rules.py |
| Assessment engine | src/security/analyzer.py |
| Flask application | src/web/app.py |
| Dashboard template | src/web/templates/dashboard.html |
| Dashboard styling | src/web/static/dashboard.css |

### Integrated Data Flow

1. Approved synthetic configuration.
2. Unified collection service.
3. Standardized device record.
4. Configuration parser.
5. Security policy evaluation.
6. Standardized findings and compliance summary.
7. Flask dashboard and JSON API.

### Security Boundary

The browser interface accepts only predefined assessment targets.
Raw configurations are excluded from assessment responses.

Live SSH collection remains separate from the browser interface.

External live-device validation and production deployment
remain future enhancements.

See the [Final Technical Report](final_report.md).
