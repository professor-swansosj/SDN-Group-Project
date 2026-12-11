FROM mcr.microsoft.com/devcontainers/python:3.11

# Apply system-level Python security remediation
USER root

RUN /usr/local/bin/python -m pip install \
    --no-cache-dir \
    --upgrade \
    "GitPython==3.2.1" \
    "pip==26.2" \
    "setuptools==84.1.0" \
    && /usr/local/bin/python -m pip check

# Restore non-root development user
USER vscode
