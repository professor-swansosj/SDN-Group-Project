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

**Current Phase: Project Foundation**

The development environment, security controls, shared data standards, and collaboration framework have been established and validated.

Core network collection, security analysis, dashboard functionality, and application testing are planned for subsequent development phases.
