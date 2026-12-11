# NetShield — Security Requirements Traceability Matrix

**Project:** NetShield — Network Security Analyzer
**Version:** 1.0.0
**Development milestone:** Checkpoint 2.3.7
**Validation scope:** Controlled and mocked development environment

## 1. Purpose

This document establishes traceability between NetShield's internal security requirements, technical implementations, automated verification evidence and remaining operational limitations.

The traceability matrix supports reproducibility, engineering accountability, regression analysis and future security reviews.

## 2. Security Requirements Traceability

### NS-SSH-001 — Authorized Network Devices Only

**Implementation:** Credential validation and SSH trust infrastructure.

**Supporting evidence:**

- test_reject_unknown_host
- test_unknown_host_prevents_connection
- test_invalid_ip_prevents_collection

**Acceptance status:** Operational prerequisite.

**Limitation:** Valid credentials, a valid IP address and a trusted SSH host key do not independently establish authorization. Explicit authorization and approved device scope must be established before live connectivity.

### NS-SSH-002 — Strict SSH Host-Key Verification

**Implementation:** src/network/ssh_trust.py and src/network/connection.py.

**Supporting tests:**

- test_build_strict_ssh_settings
- test_reject_missing_trust_store
- test_reject_empty_trust_store
- test_reject_unsafe_write_permissions
- test_reject_unknown_host
- test_matching_host_key
- test_mismatched_host_key
- test_connection_trust_parameters
- test_missing_trust_store_prevents_connection

**Acceptance status:** Verified within controlled testing.

**Limitation:** Actual SSH handshake behavior, independent host-key provenance and additional trust-store filesystem protections require operational validation.

### NS-SSH-003 — Prohibit Hardcoded Credentials

**Implementation:** src/network/credentials.py and repository secret exclusions.

**Supporting tests:**

- test_load_from_process_environment
- test_reject_missing_required_settings
- test_credential_representation_protection
- test_credentials_are_immutable
- test_credentials_not_exposed_in_logs
- test_credentials_not_exposed_in_errors
- test_credentials_not_exposed_in_connection_logs

**Acceptance status:** Implementation and controlled testing evidence established.

**Limitation:** These tests do not independently prove that the entire repository is free of secrets. Repository-level inspection remains required before publication.

### NS-SSH-004 — Approved Read-Only Commands

**Implementation:** src/network/retrieval.py.

**Supporting tests:**

- test_approved_command_parameters
- test_configuration_methods_not_invoked
- test_integrated_collection_success

**Acceptance status:** Verified within mocked testing.

**Limitation:** Application command restrictions do not replace device-side authorization. Dependency session preparation may execute additional operational commands.

### NS-SSH-005 — Explicit Connection and Command Timeouts

**Implementation:** src/network/connection.py and src/network/retrieval.py.

**Supporting tests:**

- test_connection_timeout_parameters
- test_approved_command_parameters
- test_connection_failure_without_retry
- test_connection_exception_returns_failed_record
- test_read_timeout_returns_failed_record

**Acceptance status:** Verified within mocked testing.

**Limitation:** Configured timeout parameters do not establish an absolute upper bound for the entire collection lifecycle.

### NS-SSH-006 — Prevent Uncontrolled Automatic Retries

**Implementation:** src/network/connection.py and src/network/errors.py.

**Supporting tests:**

- test_connection_failure_without_retry
- test_automatic_retry_disabled
- test_retry_policy_immutable

**Acceptance status:** Verified at the NetShield application layer.

**Limitation:** Dependency-internal connection behavior is outside the scope of these application-level assertions.

### NS-SSH-007 — Authentication Failure Handling

**Implementation:** src/network/errors.py, src/network/connection.py and src/network/retrieval.py.

**Supporting tests:**

- test_authentication_exception_classification
- test_connection_failure_without_retry
- test_connection_exception_returns_failed_record
- test_primary_failure_identity_preserved
- test_standardized_operational_failure_record

**Acceptance status:** Verified within mocked testing.

**Limitation:** Actual device authentication behavior remains subject to authorized operational validation.

### NS-SSH-008 — Connection Cleanup Attempts

**Implementation:** src/network/connection.py.

**Supporting tests:**

- test_managed_connection_success
- test_cleanup_after_operation_failure
- test_cleanup_failure_is_logged
- test_cleanup_failure_preserves_original_error
- test_establishment_and_cleanup_failure
- test_system_interruption_preserved
- test_cleanup_failure_discards_configuration
- test_primary_operational_failure_takes_precedence

**Acceptance status:** Verified within mocked testing.

**Limitation:** Dependency-internal cleanup failures may be suppressed. A cleanup method returning successfully does not independently prove that all underlying network resources have been released.

### NS-SSH-009 — Restricted Dependency Logging

**Implementation:** src/network/logging_security.py and src/network/connection.py.

**Supporting tests:**

- test_dependency_messages_are_suppressed
- test_direct_dependency_handler_is_removed
- test_application_logging_is_preserved
- test_future_descendant_logger_is_isolated
- test_logging_policy_drift_is_detected
- test_logging_policy_violation_is_sanitized
- test_last_resort_disclosure_pathway
- test_safe_descendant_logging_boundary
- test_missing_logging_protection_prevents_connection
- test_logging_policy_drift_prevents_connection
- test_restored_logging_policy_permits_connection
- test_logging_policy_verified_before_constructor
- test_unprotected_logging_prevents_live_collection

**Acceptance status:** Verified within controlled testing.

**Limitation:** Logging policy verification occurs before connection construction. Continuous runtime monitoring is not implemented. Application startup integration remains required.

### NS-SSH-010 — Standardized Operational Failure Records

**Implementation:** src/network/errors.py and src/network/retrieval.py.

**Supporting tests:**

- test_primary_failure_classification
- test_failure_catalog_completeness
- test_failure_identifiers_unique
- test_raw_exception_details_excluded
- test_serialized_diagnostic_confidentiality
- test_standardized_operational_failure_record
- test_preflight_failure_classification
- test_unexpected_collection_exception_preserved
- test_primary_operational_failure_takes_precedence

**Acceptance status:** Verified within controlled testing.

**Limitation:** Dependency exception translation may obscure the underlying operational failure. Security prerequisite failures and unexpected exceptions require separate application-level handling.

### NS-SSH-011 — Sensitive Configuration Handling

**Implementation:** src/network/retrieval.py, src/network/collector.py and repository exclusions.

**Supporting tests:**

- test_configuration_at_size_limit
- test_configuration_above_size_limit
- test_size_limit_counts_utf8_bytes
- test_invalid_response_rejected
- test_cli_error_rejected
- test_incomplete_configuration_rejected
- test_successful_collection_confidentiality
- test_failed_collection_confidentiality
- test_cleanup_failure_discards_configuration

**Acceptance status:** Partial assurance.

**Limitation:** Raw configurations remain in process memory. Configuration retention, access control, storage protection and disposal requirements require further architectural development. Response size validation occurs after retrieval.

### NS-SSH-012 — Mocked Testing Before Live Validation

**Implementation:** Automated testing infrastructure and scripts/check_test_integrity.py.

**Supporting evidence:**

- Seven discovered test modules.
- 147 unique top-level test function definitions.
- 299 discovered and successfully executed test cases.
- Zero redundant test definitions.
- 100% measured statement and branch coverage for src/network.
- Zero Bandit findings across the scanned production network modules.
- Successful forward and reverse execution order experiments for 143 affected test cases.

**Acceptance status:** Controlled testing baseline established.

**Limitation:** Mocked testing does not establish actual device connectivity, real SSH handshake behavior or production readiness.

## 3. Consolidated Test Inventory

| Test module | Discovered cases |
|---|---:|
| test_collector.py | 49 |
| test_connection.py | 29 |
| test_credentials.py | 36 |
| test_errors.py | 42 |
| test_logging_security.py | 53 |
| test_retrieval.py | 61 |
| test_ssh_trust.py | 29 |
| Total | 299 |

## 4. Verification Boundaries

NetShield uses controlled dependency simulations to evaluate connection establishment, authentication failures, timeouts, command execution and connection cleanup.

Mocked dependency behavior must not be interpreted as direct evidence of actual network-device behavior.

Python logging controls, configuration validation, error classification and local trust-store processing are evaluated through controlled local execution.

## 5. Traceability Maintenance

Security requirements must remain traceable to their supporting implementation and verification evidence.

Changes to security-sensitive functionality must include an assessment of affected requirements, corresponding regression tests and documented residual risks.

New security controls must receive unique identifiers.

Test references must be updated when supporting tests are renamed, replaced or removed.

## 6. Assurance Statement

The traceability matrix establishes evidence-based relationships between NetShield's internal security requirements and its controlled testing infrastructure.

It does not constitute external security certification, a guarantee of vulnerability-free operation or authorization to access network devices.

Authorized operational validation remains a separate acceptance milestone.

## 7. Consolidated Mocked Testing Acceptance

**Validation date:** December 11, 2026
**Development milestone:** Checkpoint 2.3.7

### 7.1 Traceability Validation

Automated comparison of documented test references against the Pytest collection inventory produced the following results:

| Validation metric | Result |
|---|---:|
| Unique documented test references | 66 |
| Discovered test function names | 147 |
| Unresolved test references | 0 |
| Discovered automated test cases | 299 |

Parameterized test identifiers were normalized before function-name extraction to prevent embedded delimiters, including IPv6 address notation, from producing incorrect inventory counts.

Reference validation establishes the existence of supporting tests. It does not independently establish the sufficiency of every test assertion.

### 7.2 Mocking Boundary Validation

The connection and retrieval testing fixtures replace the NetShield connection constructor with controlled mock objects.

An independent validation experiment intercepted the following Python connection APIs:

- socket.socket.connect
- socket.socket.connect_ex
- socket.create_connection

All 299 automated test cases passed, with zero intercepted connection attempts.

This experiment establishes independence from external network connections through the intercepted APIs under the exercised testing conditions. It does not constitute complete operating-system-level network isolation.

### 7.3 Test Integrity Utility Validation

The test integrity utility was independently evaluated using isolated temporary project directories.

| Validation scenario | Result |
|---|---|
| Unique test definitions | Pass |
| Duplicate test definitions | Pass |
| Multiple redundant definitions | Pass |
| Identical test names across separate modules | Pass |
| Empty test directory | Pass |
| Test module without test functions | Pass |

All six validation scenarios produced their expected exit codes and diagnostic markers.

The utility's inspection scope is limited to top-level synchronous and asynchronous test function definitions.

### 7.4 Acceptance Decision

The consolidated mocked testing baseline satisfies the established acceptance requirements for Checkpoint 2.3.7.

The accepted baseline consists of 299 automated test cases, 147 unique top-level test definitions, 66 resolved traceability references, zero redundant definitions, zero intercepted connection attempts and six successful integrity utility validation scenarios.

Authorized live-device validation remains outstanding. This acceptance decision does not establish production readiness, actual SSH handshake behavior or external security certification.

## 8. SSH Trust-Store Filesystem Security Traceability

The following regression tests provide verification evidence for the filesystem security controls introduced during Checkpoint 2.3.8-B.

### NS-TRUST-001 — Symbolic-Link File Rejection

- `test_reject_symbolic_link_trust_store`
- `test_unsafe_trust_store_prevents_key_loading`

### NS-TRUST-002 — Regular File Enforcement

- `test_reject_directory_as_trust_store`
- `test_reject_nonregular_trust_store`

### NS-TRUST-003 — Trust-Store Ownership

- `test_reject_unsafe_trust_ownership`

### NS-TRUST-004 — Hard-Link Restrictions

- `test_reject_multiply_linked_trust_store`

### NS-TRUST-005 — Ancestor Directory Protection

- `test_reject_unsafe_trust_directory_permissions`
- `test_reject_unsafe_indirect_trust_ancestor`
- `test_reject_unsafe_trust_ownership`
- `test_reject_invalid_trust_ancestor_type`

### NS-TRUST-006 — Symbolic-Link Ancestor Rejection

- `test_reject_symbolic_link_trust_directory`

### NS-TRUST-007 — Absolute Path and Traversal Validation

- `test_relative_trust_path_returns_absolute_path`
- `test_reject_trust_path_traversal`

### Supporting Security Verification

- `test_trust_filesystem_failure_is_sanitized`
- `test_unsafe_trust_store_prevents_key_loading`
- `test_validate_populated_trust_store`
- `test_reject_empty_trust_store`
- `test_reject_unsafe_write_permissions`
- `test_accept_safe_write_permissions`

### Verification Summary

All 46 SSH trust-store test cases passed as part of the consolidated 316-test regression suite.

The four previously reproduced unsafe filesystem conditions were rejected during post-remediation experiments.

These results establish verification evidence within the controlled development environment. They do not establish complete protection against filesystem replacement races or successful live SSH authentication.

## 9. Management Endpoint Security Traceability

**Checkpoint:** 2.3.8-D — Part II
**Validation Environment:** Controlled development environment
**Test Module:** `tests/test_endpoint.py`

### NS-ENDPOINT-001 — Conventional IP Address Validation

- `test_valid_management_endpoint`
- `test_invalid_management_endpoint`
- `test_preserve_valid_endpoint_after_hardening`

**Status:** Validated in isolation.

### NS-ENDPOINT-002 — Supported DNS Hostname Validation

- `test_valid_management_endpoint`
- `test_invalid_management_endpoint`
- `test_management_endpoint_trims_whitespace`
- `test_preserve_valid_endpoint_after_hardening`

**Status:** Validated in isolation.

### NS-ENDPOINT-003 — Malformed and Ambiguous Endpoint Rejection

- `test_invalid_management_endpoint`
- `test_reject_ambiguous_numeric_endpoint`

**Status:** Validated in isolation.

### NS-ENDPOINT-004 — Management Endpoint Representation Preservation

- `test_valid_management_endpoint`
- `test_management_endpoint_trims_whitespace`
- `test_preserve_valid_endpoint_after_hardening`

**Status:** Endpoint representation preservation validated in isolation. End-to-end SSH identity preservation pending integration testing.

### NS-ENDPOINT-005 — Active and Authenticated Transport Requirement

- `test_extract_valid_peer_address`
- `test_missing_ssh_client`
- `test_null_ssh_client`
- `test_missing_ssh_transport`
- `test_inactive_ssh_transport`
- `test_unauthenticated_ssh_transport`

**Status:** Validated using mocked SSH transports.

### NS-ENDPOINT-006 — Connected Peer Metadata Validation

- `test_extract_valid_peer_address`
- `test_invalid_peer_address`
- `test_reject_invalid_peer_port`
- `test_accept_valid_peer_port_boundaries`
- `test_reject_inconsistent_peer_address_family`
- `test_reject_scoped_ipv6_peer_address`
- `test_reject_unsupported_ipv6_scope_id`
- `test_reject_invalid_ipv6_flow_information`
- `test_accept_valid_ipv6_flow_information`

**Status:** Validated using mocked peer socket information.

### NS-ENDPOINT-007 — Peer Address Integrity

- `test_extract_valid_peer_address`
- `test_invalid_peer_address`
- `test_missing_ssh_transport`
- `test_peer_address_exception_is_sanitized`

**Status:** Partially validated. Integration-level verification of peer-address provenance and prevention of fabricated address substitution remains pending.

### NS-ENDPOINT-008 — Device Record Contract Preservation

**Status:** Pending collection pipeline integration.

The existing 413-test regression baseline establishes that the isolated endpoint implementation has not introduced a detected regression. It does not establish compatibility of the future hostname-based collection workflow.

### NS-ENDPOINT-009 — Sanitized Endpoint Failures

- `test_peer_address_exception_is_sanitized`
- `test_reject_ambiguous_numeric_endpoint`
- `test_invalid_peer_address`
- `test_reject_invalid_peer_port`
- `test_reject_inconsistent_peer_address_family`

**Status:** Recognized endpoint and peer-address failure behavior validated in isolation. Centralized operational failure classification remains pending.

### NS-ENDPOINT-010 — Isolated Automated Validation

- `test_endpoint_validation_logging`
- `test_peer_address_validation_logging`
- `test_extract_valid_peer_address`
- `test_peer_address_exception_is_sanitized`

**Supporting Evidence:** All 97 endpoint test cases passed using synthetic endpoint inputs and mocked SSH transports.

**Status:** Validated within the controlled development environment.

### 9.1 Endpoint Validation Baseline

- Endpoint tests: 97 passed.
- Unique top-level endpoint test function definitions: 22.
- Endpoint executable statements: 71.
- Endpoint measured branches: 36.
- Endpoint statement coverage: 100%.
- Endpoint branch coverage: 100%.
- Full regression suite: 413 passed.
- Static security analysis: zero reported findings.
- Authorized live endpoint validation: pending.

This traceability section records evidence for implemented endpoint controls while explicitly distinguishing isolated validation from pending integration and operational assurance.
