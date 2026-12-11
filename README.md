# NetShield — Network Security Analyzer

**Transforming network configurations into actionable security intelligence.**

## Project Overview

NetShield is a Python-based network security assessment platform designed to automate the collection, analysis, and presentation of network device security configurations.

The project seeks to bridge the gap between technical network configuration data and actionable security decisions. By identifying insecure configurations and presenting structured findings, NetShield aims to improve security visibility, operational efficiency, and configuration consistency.

## Project Objectives

- Automate authorized, read-only network device configuration collection.
- Identify insecure configurations through deterministic security rules.
- Generate standardized security findings and recommendations.
- Present assessment results through an accessible web-based dashboard.
- Establish a modular, maintainable, and extensible security assessment framework.

## System Architecture

NetShield is organized into four primary development components.

| Component | Responsibility |
|---|---|
| Network Collector | Establish authorized device connections and retrieve configuration data. |
| Security Analyzer | Evaluate configurations against defined security rules. |
| Web Dashboard | Present assessment findings, severity classifications, and recommendations. |
| Integration and Testing | Validate component functionality, interoperability, and reliability. |

## Technology Stack

| Technology | Purpose |
|---|---|
| Python 3.11 | Core application development |
| Netmiko | Network device communication |
| Flask | Web application framework |
| PyYAML | Structured configuration management |
| Docker | Containerized development environment |
| Git and GitHub | Version control and team collaboration |
| Pytest | Automated testing |
| Bandit | Static application security analysis |
| pip-audit | Python dependency vulnerability assessment |

## Security by Design

NetShield incorporates security controls throughout its development lifecycle rather than treating security as a final-stage activity.

The development environment includes:

- Non-root container operation.
- Isolated Python virtual environments.
- Targeted dependency security constraints.
- Automated dependency vulnerability assessments.
- System-level Python package remediation.
- Dependency compatibility and import validation.
- Credential and sensitive configuration exclusions.
- Local preservation of security assessment evidence.

### Validated Security Baseline

The initial dependency assessment identified 54 reported vulnerability advisory entries in the original Python environment.

Following targeted remediation, environment isolation, and a clean container rebuild, the final assessments produced the following results:

| Environment | Packages Assessed | Packages Skipped | Known Vulnerabilities Detected |
|---|---:|---:|---:|
| Project | 57 | 0 | 0 |
| System | 7 | 0 | 0 |

These results represent a point-in-time Python dependency assessment and do not establish the absence of undiscovered vulnerabilities or operating-system security risks.

## Getting Started

### Prerequisites

- Git
- Docker Desktop or a compatible Docker environment
- Visual Studio Code
- VS Code Dev Containers extension

### Clone the Repository

```bash
git clone https://github.com/djenn001/NetShield-Network-Security-Analyzer.git

cd NetShield-Network-Security-Analyzer

code .
```

### Initialize the Development Environment

Open the VS Code Command Palette and select:

```text
Dev Containers: Reopen in Container
```

The development container automatically builds the customized Python image, creates an isolated virtual environment, installs project dependencies, and performs security validation.

### Verify the Environment

```bash
python -m pip check

python -m pip_audit

python -c "import netmiko, flask, yaml; print('[IMPORTS_OK]')"
```

### Configure Environment Variables

```bash
cp .env.example .env
```

Populate the local environment file with authorized device connection information when needed. Environment variables must be loaded through an appropriate mechanism before application execution.

Never commit credentials, private keys, or sensitive network configurations to the repository.

## Repository Structure

```text
NetShield-Network-Security-Analyzer/
├── .devcontainer/
│   ├── Dockerfile
│   └── devcontainer.json
├── data/
├── docs/
│   ├── data_contract.md
│   └── team_workflow.md
├── logs/
├── reports/
├── scripts/
│   └── setup_environment.sh
├── src/
│   ├── network/
│   ├── security/
│   └── web/
│       ├── static/
│       └── templates/
├── tests/
├── .env.example
├── .gitignore
├── constraints.txt
├── requirements.txt
├── requirements-dev.txt
└── README.md
```

## Development Workflow

NetShield follows a collaborative feature-branch development model.

Contributors are expected to:

1. Synchronize with the main branch.
2. Develop within their designated feature branch.
3. Implement modular and documented functionality.
4. Validate changes through testing and security assessments.
5. Submit pull requests for peer review.
6. Integrate approved changes into the main branch.

Refer to [Team Development Workflow](docs/team_workflow.md) for additional guidance.

## Shared Data Standards

All development components must adhere to the standardized data structures established in the [NetShield Shared Data Contract](docs/data_contract.md).

Consistent data structures support interoperability, reliable security assessments, and independent component development.

## Ethical Use

NetShield is intended exclusively for educational purposes, authorized network security assessments, and defensive cybersecurity operations.

Users must obtain appropriate authorization before connecting to or assessing any network infrastructure.

## Project Status

**Functional MVP - Technically Accepted**

Acceptance date: December 11, 2026.

Accepted technical baseline: 2dcaadb.

The network collector, security analysis engine,
Flask dashboard and assessment API have been
implemented, validated and merged into main.

## Implemented Capabilities

- Secure SSH collection infrastructure.
- Offline configuration collection.
- Automated security policy evaluation.
- Standardized findings and recommendations.
- Policy compliance calculations.
- Browser-based security dashboard.
- Structured JSON assessment API.

## Final Technical Validation

| Metric | Result |
|---|---:|
| Passing automated tests | 435 |
| Test pass rate | 100% |
| Unique test definitions | 197 |
| Test modules | 11 |
| Redundant definitions | 0 |
| Lines scanned by Bandit | 1,597 |
| Bandit findings | 0 |
| Broken requirements | 0 |

## Assessment Results

| Configuration | Passed | Failed | Errors | Compliance |
|---|---:|---:|---:|---:|
| Secure | 3 | 0 | 0 | 100% |
| Mixed | 2 | 1 | 0 | 66.67% |
| Insecure | 0 | 3 | 0 | 0% |
| Incomplete | 0 | 0 | 3 | N/A |

## Quick Start

From the repository root, activate the environment:

    source .venv/bin/activate

Launch the application:

    python -m flask --app src.web.app run --host 127.0.0.1 --port 5001

Open http://localhost:5001.

For development containers, privately forward port 5001.
If necessary, restart Flask with --host 0.0.0.0.

No external device or credentials are required for offline use.

## Application Endpoints

| Endpoint | Purpose |
|---|---|
| / | Security dashboard |
| /?device=secure | Selected device assessment |
| /api/assessment/mixed | JSON assessment |
| /health | Application health |

## Project Documentation

- [Final Technical Report](docs/final_report.md)
- [System Architecture](docs/architecture.md)
- [Shared Data Contract](docs/data_contract.md)
- [Security Controls](docs/security_controls.md)
- [Security Traceability](docs/security_traceability.md)
- [Team Development Workflow](docs/team_workflow.md)

## Future Enhancements and Production Readiness

- Independently trusted external live-device validation.
- Advanced configuration parsing and AAA support.
- Expanded security assessment policies.
- Multi-vendor configuration support.
- Production authentication and authorization.
- Production WSGI deployment and TLS.
- Operational monitoring and assessment history.
- Continuous security validation.

The browser application uses approved synthetic configurations.
External live SSH validation remains deferred pending
independent host-key verification.

Compliance scores reflect the defined policies, not overall risk.
Zero Bandit findings do not establish an absence of vulnerabilities.

NetShield is an academic MVP, not a production-ready platform.

## Academic Submission

Florida State College at Jacksonville

Software Defined Networking Group Project

### Submission Documentation

- [Original Assignment Requirements](docs/assignment_requirements.md)
- [Academic Requirements Alignment](docs/assignment_alignment.md)
- [Installation Guide](docs/setup.md)
- [User Guide and API Reference](docs/usage.md)
- [Final Technical Report](docs/final_report.md)

### Application Entry Point

    python main.py

The original collaborative development history has been
preserved through a history-preserving repository merge.

### Group Contributions

- [Group Contribution Breakdown](docs/contributions.md)
