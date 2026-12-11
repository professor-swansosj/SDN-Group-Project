"""
NetShield - Security configuration parser.

Extract security-relevant attributes from
Cisco IOS running configurations.
"""

import re

from src.network.collector import (
    normalize_configuration,
    validate_configuration,
)


def parse_configuration(configuration: str) -> dict:
    """Extract structured security attributes."""

    configuration = normalize_configuration(configuration)
    validate_configuration(configuration)

    parsed = {
        "vty_lines": [],
        "local_account_configured": False,
        "remote_logging_configured": False,
    }

    current_vty = None

    for raw_line in configuration.splitlines():

        line = raw_line.strip().lower()

        if not line or line.startswith("!"):
            current_vty = None
            continue

        # Identify top-level configuration commands.

        if not raw_line[0].isspace():

            current_vty = None

            if re.fullmatch(r"line vty \d+(?: \d+)?", line):

                current_vty = {
                    "transport": [],
                    "login_local": False,
                }

                parsed["vty_lines"].append(current_vty)

            elif line.startswith("username "):

                if re.search(
                    r"\bsecret\s+(?:\d+\s+)?\S+",
                    line,
                ):
                    parsed["local_account_configured"] = True

            elif line.startswith("logging host "):

                if len(line.split()) >= 3:
                    parsed["remote_logging_configured"] = True

            continue

        # Evaluate commands within VTY configuration blocks.

        if current_vty is not None:

            if line.startswith("transport input "):

                current_vty["transport"] = line.split()[2:]

            elif line == "login local":

                current_vty["login_local"] = True

            elif (
                line in ("login", "no login", "no login local")
                or line.startswith("login authentication ")
            ):

                current_vty["login_local"] = False

            elif line == "no transport input":

                current_vty["transport"] = []

    return parsed
