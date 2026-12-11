"""
NetShield - Authorized live collection entry point.
"""

import argparse
import json
import logging
import sys

from pathlib import Path

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1])
)

from src.network.service import collect_configuration
from src.network.errors import CollectionRequestError


def main():

    parser = argparse.ArgumentParser(
        description="NetShield authorized live collection"
    )

    parser.add_argument(
        "--authorized",
        action="store_true",
        help="Confirm authorization to access the target.",
    )

    parser.add_argument(
        "--known-hosts",
        type=Path,
        default=None,
    )

    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )

    try:

        result = collect_configuration(
            mode="live",
            authorized=args.authorized,
            known_hosts_path=args.known_hosts,
        )

    except CollectionRequestError:

        print(json.dumps({
            "status": "FAILED",
            "message": "Collection request rejected.",
        }))

        return 2

    except Exception:

        print(json.dumps({
            "status": "FAILED",
            "message": "Collection could not be completed.",
        }))

        return 4

    if result["status"] != "SUCCESS":

        print(json.dumps({
            "status": "FAILED",
            "failure": result["failure"],
        }, indent=2))

        code = result["failure"]["code"]

        if code in ("NS-ERR-001", "NS-ERR-002"):
            return 2

        if code == "NS-ERR-003":
            return 3

        return 1

    record = result["device_record"]

    summary = {
        "status": "SUCCESS",
        "hostname": record["hostname"],
        "ip_address": record["ip_address"],
        "platform": record["platform"],
        "configuration_bytes": len(
            record["running_config"].encode("utf-8")
        ),
        "raw_configuration_displayed": False,
    }

    print(json.dumps(summary, indent=2))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
