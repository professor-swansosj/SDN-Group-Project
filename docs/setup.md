# NetShield Installation Guide

## Prerequisites

- Git
- Docker
- Visual Studio Code
- Dev Containers extension
- Python 3.11 development environment

## Installation

Clone the submission repository:

    git clone https://github.com/djenn001/SDN-Group-Project.git
    cd SDN-Group-Project

Open the repository in Visual Studio Code and select
Dev Containers: Reopen in Container.

The development container automatically installs the
application and development dependencies.

Activate the project environment:

    source .venv/bin/activate

## Launch

    python main.py

Privately forward port 5001 when using a development container.

If necessary, use the container-compatible launch command:

    python -m flask --app src.web.app run --host 0.0.0.0 --port 5001

Open http://localhost:5001.

The application uses synthetic configurations by default.
No external device credentials are required.

## Validation

    python -m pip check
    python -m pytest tests/ -q
    python scripts/check_test_integrity.py
    python -m bandit -r src/ -ll

## Security

Never commit credentials, private configurations or SSH keys.

External live collection requires authorization and independently
verified SSH host keys.

The Flask development server is not intended for production use.
