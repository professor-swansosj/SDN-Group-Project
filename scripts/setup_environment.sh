#!/usr/bin/env bash

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

cd "$ROOT_DIR"

echo "[SETUP_START] Initializing NetShield environment"

# Establish isolated Python environment
python3 -m venv .venv

VENV_PYTHON="$ROOT_DIR/.venv/bin/python"

echo "[VENV_OK] Virtual environment established"

# Install approved package management tools
"$VENV_PYTHON" -m pip install --upgrade \
    "pip==26.2" \
    "setuptools==84.1.0"

echo "[PACKAGE_TOOLS_OK] Package management tools installed"

# Install application and development dependencies
"$VENV_PYTHON" -m pip install \
    -r requirements-dev.txt \
    -c constraints.txt

echo "[DEPENDENCIES_OK] Dependencies installed"

# Validate dependency compatibility
"$VENV_PYTHON" -m pip check

echo "[COMPATIBILITY_OK] Dependency compatibility verified"

# Validate application imports
"$VENV_PYTHON" -c "import netmiko, flask, yaml"

echo "[IMPORTS_OK] Application imports verified"

# Conduct dependency security assessment
mkdir -p reports

"$VENV_PYTHON" -m pip_audit \
    --format json \
    --output reports/dependency_audit_setup.json

echo "[SECURITY_AUDIT_OK] No known dependency vulnerabilities detected"

echo "[SETUP_END] NetShield environment successfully initialized"
