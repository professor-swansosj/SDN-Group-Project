# NetShield — Security Controls and Operational Requirements

**Project:** NetShield — Network Security Analyzer
**Document version:** 1.0.0
**Development milestone:** Checkpoint 2.3.6
**Status:** Mocked implementation validated; live-device validation pending

## 1. Purpose

This document establishes the security controls, operational requirements, validation expectations and known limitations governing NetShield's network collection functionality.

NetShield is designed to transform network configurations into actionable security intelligence while prioritizing confidentiality, integrity, controlled access and operational accountability.

## 2. Security Design Principles

NetShield incorporates the following security design principles:

- Fail-closed security enforcement.
- Least-privilege network access.
- Defense in depth.
- Explicit trust establishment.
- Controlled configuration retrieval.
- Confidentiality-preserving observability.
- Standardized failure handling.
- Verification before operational deployment.

## 3. Security Control Register

| Control ID | Security requirement | Implementation status |
|---|---|---|
| NS-SSH-001 | Access authorized network devices only | Operational prerequisite |
| NS-SSH-002 | Enforce strict SSH host-key verification | Implemented and mocked |
| NS-SSH-003 | Prohibit hardcoded credentials | Implemented |
| NS-SSH-004 | Restrict collection to approved read-only commands | Implemented and mocked |
| NS-SSH-005 | Configure explicit connection and command timeouts | Implemented and mocked |
| NS-SSH-006 | Prevent uncontrolled automatic retries | Implemented |
| NS-SSH-007 | Handle authentication failures | Implemented and mocked |
| NS-SSH-008 | Attempt connection cleanup after acquisition | Implemented and mocked |
| NS-SSH-009 | Restrict sensitive dependency logging | Implemented and tested |
| NS-SSH-010 | Standardize operational failure records | Implemented and tested |
| NS-SSH-011 | Control sensitive configuration handling | Partially implemented |
| NS-SSH-012 | Require mocked testing before live validation | Mocked baseline established |

These identifiers represent internal NetShield security controls and do not constitute certification against an external compliance framework.

## 4. Credential Management

Device credentials are supplied through environment variables.

Credentials must never be committed to source control, included in assessment records or intentionally written to application logs.

Credential validation must occur before connection establishment.

Credential objects must exclude usernames and passwords from their default string representations. This protection does not eliminate the need for secure memory and environment handling.

## 5. SSH Trust Requirements

NetShield requires strict SSH server identity verification.

Unknown or untrusted devices must not be automatically accepted.

SSH host keys must be obtained or verified through an independently trusted source before enrollment.

Trust stores must be protected against unauthorized modification.

Trust-store ownership, symbolic-link handling and filesystem replacement risks must be reviewed before live-device validation.

## 6. Connection Management

Network connections must use explicitly configured timeout values.

Connection management must attempt cleanup whenever a connection object has been acquired.

A cleanup failure must not replace an existing primary operational failure.

A cleanup failure following successful configuration retrieval must prevent the operation from returning a successful collection record.

NetShield does not automatically retry rejected or failed connections.

## 7. Logging Security

NetShield distinguishes application observability from sensitive dependency logging.

Application logs may contain sanitized operational markers and standardized error codes.

Raw configuration responses, credentials and unsanitized dependency exception details must not be intentionally written to application logs.

### 7.1 Restricted Dependency Namespaces

The following logging namespaces and their descendants are restricted:

- netmiko
- paramiko

Restricted dependency logging must be configured using approved NullHandler instances and controlled propagation boundaries.

Handlerless, non-propagating restricted loggers must be rejected because they can activate Python's fallback logging mechanism.

### 7.2 Mandatory Application Startup Contract

The application entry point must initialize dependency logging protection after establishing application logging configuration and before initiating network operations.

```python
from src.network.logging_security import (
    configure_secure_dependency_logging,
)

configure_secure_dependency_logging()
```

This initialization must occur before any managed network connection is requested.

The managed connection component independently verifies the logging security policy before constructing a network connection.

An invalid logging policy must raise LoggingSecurityError and prevent connection establishment.

The application must not automatically bypass or weaken this security requirement.

### 7.3 Runtime Configuration Changes

Application components must not modify restricted logging namespaces during active network operations.

If logging configuration is intentionally changed, dependency logging protection must be restored and verified before another collection operation is attempted.

The current implementation verifies policy state before connection construction. It does not continuously monitor logging configuration throughout the entire connection lifecycle.

## 8. Configuration Retrieval

The current approved collection command is:

```text
show running-config
```

Configuration retrieval must remain read-only.

Retrieved responses must undergo validation for expected structure, completeness, size and recognized command errors.

Raw configurations must be treated as sensitive information.

A failed collection record must not contain raw configuration data.

The application-level command restriction does not replace device-side authorization or least-privilege account configuration.

## 9. Standardized Failure Handling

NetShield distinguishes between:

- Invalid collection requests and unmet security prerequisites.
- Recognized operational failures.
- Unexpected programming errors and system interruptions.

Recognized operational failures are classified using standardized error identifiers.

| Error code | Classification |
|---|---|
| NS-ERR-001 | Invalid collection request |
| NS-ERR-002 | Invalid credentials |
| NS-ERR-003 | SSH trust failure |
| NS-ERR-004 | Authentication failure |
| NS-ERR-005 | Connection failure |
| NS-ERR-006 | Command timeout |
| NS-ERR-007 | Invalid configuration |
| NS-ERR-008 | SSH protocol failure |
| NS-ERR-009 | Connection cleanup failure |
| NS-ERR-010 | Recognized operational failure |

Security prerequisite violations must prevent the requested operation.

Unexpected exceptions must not be silently converted into ordinary operational failures.

Application entry points must handle propagated exceptions without exposing sensitive exception details to unauthorized audiences.

## 10. Security Remediation Register

| Finding | Description | Status |
|---|---|---|
| NS-LOG-001 | Potential raw configuration disclosure through dependency logging | Mitigated in controlled testing |
| NS-LOG-002 | Unrestricted dependency logging propagation | Mitigated in controlled testing |
| NS-LOG-003 | Absence of centralized logging security policy | Implemented |
| NS-LOG-004 | Fallback logging confidentiality bypass | Remediated and regression tested |

## 11. Automated Validation Baseline

The verified development baseline for Checkpoint 2.3.6 includes:

| Validation metric | Result |
|---|---:|
| Automated test cases passed | 299 |
| Unique test function definitions | 147 |
| Redundant test definitions | 0 |
| Measured production statements | 375 |
| Measured production branches | 118 |
| Statement coverage | 100% |
| Branch coverage | 100% |
| Bandit findings | 0 |
| Bandit lines scanned | 825 |
| Bandit exclusions through nosec | 0 |
| Affected tests passed in each tested execution order | 143 |

These results establish a controlled development baseline and do not constitute proof of complete security or production readiness.

## 12. Known Limitations and Residual Risks

| Risk ID | Description | Required disposition |
|---|---|---|
| NS-RISK-001 | Application startup logging initialization is not yet integrated | Resolve before application-driven network operations |
| NS-RISK-002 | Logging configuration may change after policy verification | Restrict runtime reconfiguration and evaluate additional safeguards |
| NS-RISK-003 | Trust-store ownership and filesystem replacement risks | Review before live-device validation |
| NS-RISK-004 | Dependency exceptions may obscure underlying SSH failure causes | Review classification accuracy |
| NS-RISK-005 | Dependency cleanup methods may suppress internal errors | Evaluate during live-device validation |
| NS-RISK-006 | Test isolation depends on internal pytest logging attributes | Revalidate following pytest upgrades |
| NS-RISK-007 | Actual authorized SSH connectivity remains untested | Complete authorized live-device validation |
| NS-RISK-008 | Environment snapshots may contain unrelated sensitive variables | Minimize environment data exposure |
| NS-RISK-009 | Raw configurations remain in process memory | Establish configuration lifecycle and access requirements |
| NS-RISK-010 | Platform metadata is supplied by the caller | Evaluate device-derived platform verification |
| NS-RISK-011 | Logging state restoration logic is duplicated across test fixtures | Review maintainability |

## 13. Operational Readiness Requirements

Before conducting authorized live-device validation:

1. Confirm authorization and the approved device scope.
2. Establish independently verified SSH host-key trust.
3. Review trust-store filesystem protections.
4. Configure least-privilege device credentials.
5. Initialize dependency logging security.
6. Verify connection and command restrictions.
7. Confirm sensitive configuration handling requirements.
8. Reexecute automated tests and security analysis.
9. Document live validation outcomes.

No successful mocked test result shall be interpreted as evidence that an actual network device has been securely accessed.

## 14. Security Assurance Statement

NetShield treats security as an ongoing engineering responsibility rather than a one-time validation activity.

Automated testing, static analysis, manual review, controlled experimentation and authorized operational validation collectively contribute to security assurance.

Security controls must remain verifiable, maintainable and enforceable throughout the system's development lifecycle.

## 15. Security Requirements Traceability

Supporting implementation references, automated
verification evidence and consolidated mocked
testing acceptance are maintained in the
[Security Requirements Traceability Matrix](security_traceability.md).

## 16. SSH Trust-Store Filesystem Hardening

**Checkpoint:** 2.3.8-B

**Parent security requirement:** NS-SSH-002

**Validation date:** December 11, 2026

### 16.1 Security Findings

Controlled filesystem experiments identified four conditions under which the original SSH trust-store implementation accepted filesystem objects or paths that did not satisfy the proposed filesystem security policy.

| Finding ID | Description | Remediation status |
|---|---|---|
| NS-TRUST-F001 | Symbolic-link trust-store acceptance | Remediated |
| NS-TRUST-F002 | Multiply linked trust-store acceptance | Remediated |
| NS-TRUST-F003 | Unsafe ancestor directory acceptance | Remediated |
| NS-TRUST-F004 | Symbolic-link ancestor acceptance | Remediated |

The findings were reproduced using synthetic host keys and isolated temporary directories. No actual device compromise or unauthorized access was observed or established.

### 16.2 Filesystem Security Controls

| Control ID | Security requirement |
|---|---|
| NS-TRUST-001 | Reject symbolic-link trust-store files. |
| NS-TRUST-002 | Accept only regular trust-store files. |
| NS-TRUST-003 | Require trust-store ownership by the effective process user. |
| NS-TRUST-004 | Require exactly one hard link to the trust-store file. |
| NS-TRUST-005 | Require appropriately owned ancestor directories without group or other write permissions. |
| NS-TRUST-006 | Reject symbolic-link ancestor directories. |
| NS-TRUST-007 | Return an absolute validated path and reject explicit parent-directory traversal components. |

Ancestor directories must be owned by either root or the effective process user.

Filesystem validation is performed before host-key loading. Existing requirements for nonempty trust stores, trusted host entries, and strict SSH host-key verification remain applicable.

### 16.3 Verification Evidence

The following results were observed during controlled development validation:

- 316 automated test cases passed.
- 159 unique top-level test function definitions were identified.
- Zero redundant test definitions were identified.
- 46 SSH trust-store test cases passed.
- 407 production statements and 136 measured branches achieved 100% coverage.
- All five post-remediation filesystem experiment scenarios passed.
- All four previously reproduced unsafe filesystem conditions were rejected.
- The operational trust-store filesystem passed validation.
- The empty operational trust store was correctly rejected.
- Unrestricted Bandit analysis scanned 882 lines of production code and reported zero findings, zero skipped files, and zero suppressed lines.

### 16.4 Testing Infrastructure

Synthetic temporary directories are created beneath the effective user's protected home directory.

This approach accommodates the filesystem security policy without introducing exceptions for testing environments. Temporary directories are removed during normal fixture teardown.

The testing infrastructure requires a writable home directory with appropriately protected ancestry and overrides Pytest's standard temporary-path fixture behavior.

### 16.5 Residual Risks and Operational Boundaries

Filesystem metadata validation reduces exposure to unauthorized trust-store manipulation but does not eliminate all time-of-check/time-of-use risks.

The current implementation is oriented toward Linux and POSIX filesystem ownership and permission semantics.

Successful filesystem validation does not establish the authenticity or provenance of enrolled host keys. Independent host-key verification remains mandatory before live device collection.

Automated test coverage and static security analysis do not establish the absence of all vulnerabilities or production readiness.

Live SSH connectivity, actual server host-key verification, and authorized configuration retrieval remain subject to subsequent operational validation.

## 17. External Device Connectivity and Trust Verification

**Checkpoint:** 2.3.8-C

**Validation date:** December 11, 2026

**Status:** Partially validated — independent device identity verification pending.

### 17.1 Authorized Target

- Environment: Cisco DevNet Catalyst 8000V Always-On Sandbox
- Platform: Cisco IOS XE
- Hostname: devnetsandboxiosxec8k.cisco.com
- Observed IPv4 address: 131.226.217.182
- SSH port: 22
- Intended operation: Authorized, read-only running-configuration retrieval

### 17.2 Observed Operational Evidence

- DNS resolution succeeded.
- TCP connectivity to port 22 was established in 0.091 seconds.
- One 2048-bit RSA public host key was acquired.
- The presented SHA-256 fingerprint was successfully calculated.
- The inspection directory and public-key file satisfied the expected POSIX permission requirements.
- No SSH authentication credentials were transmitted during the validation experiments.

### 17.3 Presented Host-Key Fingerprint

`SHA256:5ivap2a7p9Rld25zvmG7SCqyl6agZQU8CiVt+yAQg9Y`

This fingerprint represents an observed public host key and must not be interpreted as an independently verified or trusted device identity.

### 17.4 External Verification Dependency

An authoritative, independent SSH host-key reference has not been established.

The HTTPS management interface presented a certificate warning. Consequently, that interface was not accepted as a trustworthy source of independent device identity evidence.

No credentials were submitted through the unverified HTTPS interface.

### 17.5 Security Disposition

The presented SSH host key remains unenrolled in NetShield's operational trust store.

Live SSH authentication and configuration retrieval are deferred until independent device identity verification can be completed.

Development and controlled testing of the secure validation entry point may proceed without relaxing existing SSH security requirements.

## 18. Management Endpoint Validation and Peer Identification

**Checkpoint:** 2.3.8-D — Part II
**Assessment Date:** December 11, 2026
**Implementation Status:** Implemented and validated in isolation; collection integration pending.

### 18.1 Purpose

NetShield distinguishes the intended management endpoint from the IP address observed through an established SSH transport.

This separation supports DNS-based management endpoints while preserving the original endpoint identifier for SSH host-key verification and obtaining connected peer information for downstream device records.

Endpoint validation does not independently establish device authorization, DNS authenticity, or SSH host identity.

### 18.2 Security Assessment Findings

| Finding ID | Description | Internal Priority | Disposition |
|---|---|---|---|
| NS-ENDPOINT-F001 | Acceptance of ambiguous hexadecimal numeric endpoints | Medium | Remediated |
| NS-ENDPOINT-F002 | Acceptance of invalid TCP peer ports | Medium | Remediated |
| NS-ENDPOINT-F003 | Acceptance of inconsistent IP address families and socket tuple formats | Medium | Remediated |
| NS-ENDPOINT-F004 | Acceptance of unsupported IPv6 scope information | Medium | Remediated |

The assessment evaluated 20 synthetic boundary conditions and reproduced 13 instances of behavior inconsistent with the proposed endpoint validation policy.

All 13 reproduced conditions were subsequently rejected following targeted remediation.

These findings represent application validation weaknesses rather than demonstrated exploitation.

### 18.3 Endpoint Security Control Register

| Control ID | Requirement |
|---|---|
| NS-ENDPOINT-001 | Accept supported conventional IPv4 and unscoped IPv6 management addresses. |
| NS-ENDPOINT-002 | Accept supported ASCII DNS hostname formats within established length restrictions. |
| NS-ENDPOINT-003 | Reject malformed endpoints and ambiguous numeric address representations. |
| NS-ENDPOINT-004 | Preserve the validated management endpoint representation for downstream SSH identity verification. |
| NS-ENDPOINT-005 | Obtain connected peer information through an active and authenticated SSH transport. |
| NS-ENDPOINT-006 | Reject unavailable or malformed peer information, invalid TCP ports, inconsistent address families, and unsupported IPv6 metadata. |
| NS-ENDPOINT-007 | Do not fabricate peer addresses or substitute preconnection DNS results for observed peer information. |
| NS-ENDPOINT-008 | Preserve the standardized device record contract during endpoint integration. |
| NS-ENDPOINT-009 | Sanitize recognized endpoint and peer-address validation failures. |
| NS-ENDPOINT-010 | Validate endpoint functionality using isolated automated tests and mocked SSH transports before authorized live execution. |

Controls NS-ENDPOINT-007 and NS-ENDPOINT-008 require additional integration-level verification. Control NS-ENDPOINT-004 requires confirmation that the validated endpoint is preserved throughout connection establishment and SSH trust verification.

### 18.4 Supported Endpoint Policy

The current implementation supports:

- Conventional IPv4 addresses.
- Unscoped IPv6 addresses.
- ASCII DNS hostnames and fully qualified domain names without trailing dots.
- DNS labels containing up to 63 characters.
- DNS hostname representations containing up to 253 characters.

The implementation rejects malformed numeric address representations, unsupported characters, embedded whitespace, URL formats, embedded port specifications, and scoped IPv6 addresses.

These restrictions represent the current MVP implementation policy and do not imply that excluded endpoint formats are universally insecure.

### 18.5 Connected Peer Validation

Connected peer identification requires:

1. An available SSH client.
2. An available SSH transport.
3. An active SSH session.
4. Successful SSH authentication.
5. Available peer socket information.
6. A valid IPv4 or IPv6 address.
7. An integer TCP peer port between 1 and 65535.
8. Consistency between the address family and socket tuple format.
9. Supported IPv6 flow information and a zero scope identifier.

Boolean values are explicitly rejected where integer socket metadata is required.

The validated peer address is normalized before being returned to the caller.

### 18.6 Validation Evidence

| Validation Activity | Result |
|---|---|
| Initial endpoint automated tests | 59 passed |
| Additional security regression tests | 38 passed |
| Total endpoint automated tests | 97 passed |
| Endpoint executable statements | 71 |
| Endpoint measured branches | 36 |
| Endpoint statement coverage | 100% |
| Endpoint branch coverage | 100% |
| Full regression suite | 413 passed |
| Network executable statements | 478 |
| Network measured branches | 172 |
| Network statement coverage | 100% |
| Network branch coverage | 100% |
| Test modules inspected | 8 |
| Top-level test definitions inspected | 181 |
| Redundant test definitions | 0 |
| Bandit lines scanned | 1026 |
| Bandit findings | 0 |
| Bandit skipped files | 0 |
| Bandit suppressed lines | 0 |

The complete regression suite executed successfully in 1.26 seconds.

All reproduced endpoint boundary weaknesses were addressed through targeted remediation and permanent automated regression tests.

### 18.7 Residual Risks and Implementation Boundaries

- Peer identification depends on Netmiko and Paramiko transport interfaces, including the Netmiko `remote_conn_pre` attribute.
- Endpoint syntax validation does not establish authorization to access a device.
- Connected peer information does not independently establish SSH host identity.
- Peer port validation currently establishes format and range, not correspondence with the requested management port.
- DNS-based endpoint integration and failure-record handling remain
