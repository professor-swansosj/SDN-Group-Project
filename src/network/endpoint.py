"""
NetShield - Network Security Analyzer

Management endpoint validation and connected
SSH peer-address identification.
"""

import logging
import re

from ipaddress import ip_address

from netmiko.base_connection import BaseConnection


logger = logging.getLogger(__name__)


class EndpointValidationError(ValueError):
    """Represent an invalid management endpoint."""


class PeerAddressError(Exception):
    """Represent unavailable or invalid SSH peer information."""


DNS_LABEL_PATTERN = re.compile(
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
)

NUMERIC_ADDRESS_LABEL_PATTERN = re.compile(
    r"(?:[0-9]+|0[xX][0-9A-Fa-f]+)"
)

def validate_management_endpoint(endpoint: str) -> str:
    """Validate an IP address or supported DNS hostname."""

    if not isinstance(endpoint, str):
        raise EndpointValidationError(
            "Management endpoint must be a string."
        )

    endpoint = endpoint.strip()

    if not endpoint or any(
        char.isspace() for char in endpoint
    ):
        raise EndpointValidationError(
            "Management endpoint is invalid."
        )

    # Scoped IPv6 addresses are outside the current MVP.
    if "%" in endpoint:
        raise EndpointValidationError(
            "Scoped management endpoints are unsupported."
        )

    # Validate IP-based management endpoints.
    try:
        ip_address(endpoint)

    except ValueError:
        pass

    else:
        logger.info("[IP_ENDPOINT_VALIDATED]")

        return endpoint

    # Validate DNS-based management endpoints.
    if len(endpoint) > 253:
        raise EndpointValidationError(
            "Management hostname exceeds the supported length."
        )

    labels = endpoint.split(".")

    if not all(
        DNS_LABEL_PATTERN.fullmatch(label)
        for label in labels
    ):
        raise EndpointValidationError(
            "Management hostname is invalid."
        )

    # Reject ambiguous numeric IP-like endpoints.
    if all(
        NUMERIC_ADDRESS_LABEL_PATTERN.fullmatch(label)
        for label in labels
    ):
        raise EndpointValidationError(
            "Numeric management endpoint is invalid."
        )

    logger.info("[DNS_ENDPOINT_VALIDATED]")

    return endpoint


def extract_connected_peer_address(
    connection: BaseConnection,
) -> str:
    """Obtain the IP address of an authenticated SSH peer."""

    client = getattr(
        connection,
        "remote_conn_pre",
        None,
    )

    if client is None:
        raise PeerAddressError(
            "SSH client is unavailable."
        )

    transport = client.get_transport()

    if transport is None:
        raise PeerAddressError(
            "SSH transport is unavailable."
        )

    if not transport.is_active():
        raise PeerAddressError(
            "SSH transport is inactive."
        )

    if not transport.is_authenticated():
        raise PeerAddressError(
            "SSH transport is not authenticated."
        )

    try:
        peer = transport.getpeername()

    except OSError:
        raise PeerAddressError(
            "SSH peer address could not be obtained."
        ) from None

    if (
        not isinstance(peer, tuple)
        or len(peer) not in (2, 4)
        or not isinstance(peer[0], str)
    ):
        raise PeerAddressError(
            "SSH peer address has an invalid format."
        )


    # Validate the TCP peer port.
    port = peer[1]

    if type(port) is not int or not 1 <= port <= 65535:
        raise PeerAddressError(
            "SSH peer port is invalid."
        )

    # Scoped IPv6 addresses are outside the current MVP.
    if "%" in peer[0]:
        raise PeerAddressError(
            "Scoped SSH peer addresses are unsupported."
        )

    try:
        address = ip_address(peer[0])

    except ValueError:
        raise PeerAddressError(
            "SSH peer IP address is invalid."
        ) from None

    # Enforce address-family and socket tuple consistency.
    if address.version == 4 and len(peer) != 2:
        raise PeerAddressError(
            "IPv4 peer address format is invalid."
        )

    if address.version == 6:

        if len(peer) != 4:
            raise PeerAddressError(
                "IPv6 peer address format is invalid."
            )

        flow_info = peer[2]
        scope_id = peer[3]

        if (
            type(flow_info) is not int
            or not 0 <= flow_info <= 0xFFFFF
        ):
            raise PeerAddressError(
                "IPv6 peer flow information is invalid."
            )

        if type(scope_id) is not int or scope_id != 0:
            raise PeerAddressError(
                "IPv6 peer scope is unsupported."
            )

    logger.info("[CONNECTED_PEER_ADDRESS_VALIDATED]")

    return str(address)
