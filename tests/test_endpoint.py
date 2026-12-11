"""
NetShield - Network Security Analyzer

Automated validation of management endpoints
and connected SSH peer-address identification.
"""

import logging

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from src.network.endpoint import (
    EndpointValidationError,
    PeerAddressError,
    validate_management_endpoint,
    extract_connected_peer_address,
)


# Management endpoint validation


@pytest.mark.parametrize(
    "endpoint",
    [
        "192.0.2.10",
        "198.51.100.20",
        "2001:db8::10",
        "2001:0DB8:0000:0000:0000:0000:0000:0010",
        "router-01",
        "core-router.netshield.example",
        "ROUTER.NETSHIELD.EXAMPLE",
        "router123.example",
        "a" * 63,
        ".".join(["a" * 63] * 3 + ["b" * 61]),
    ],
)
def test_valid_management_endpoint(endpoint):

    assert validate_management_endpoint(
        endpoint
    ) == endpoint


@pytest.mark.parametrize(
    "endpoint",
    [
        None,
        123,
        [],
        "",
        "   ",
        "router example",
        "router\texample",
        "router\nexample",
        "https://router.example",
        "router.example:22",
        "router.example/path",
        "999.999.999.999",
        "192.168.001.001",
        "12345",
        "-router.example",
        "router-.example",
        "router..example",
        ".router.example",
        "router.example.",
        "router_name.example",
        "routér.example",
        "fe80::1%eth0",
        "a" * 64,
        ".".join(["a" * 63] * 4),
    ],
)
def test_invalid_management_endpoint(endpoint):

    with pytest.raises(EndpointValidationError):

        validate_management_endpoint(endpoint)


def test_management_endpoint_trims_whitespace():

    result = validate_management_endpoint(
        "  router.example  "
    )

    assert result == "router.example"


@pytest.mark.parametrize(
    "endpoint, marker",
    [
        (
            "192.0.2.10",
            "[IP_ENDPOINT_VALIDATED]",
        ),
        (
            "router.example",
            "[DNS_ENDPOINT_VALIDATED]",
        ),
    ],
)
def test_endpoint_validation_logging(
    endpoint,
    marker,
    caplog,
):

    with caplog.at_level(logging.INFO):

        validate_management_endpoint(endpoint)

    assert marker in caplog.text


# Mocked SSH connection infrastructure


@pytest.fixture
def mock_ssh_connection():
    """Provide an isolated authenticated SSH transport."""

    transport = MagicMock()

    transport.is_active.return_value = True

    transport.is_authenticated.return_value = True

    transport.getpeername.return_value = (
        "192.0.2.10",
        22,
    )

    client = MagicMock()

    client.get_transport.return_value = transport

    connection = SimpleNamespace(
        remote_conn_pre=client
    )

    return connection, client, transport



# Successful peer-address identification


@pytest.mark.parametrize(
    "peer, expected",
    [
        (
            ("192.0.2.10", 22),
            "192.0.2.10",
        ),
        (
            ("198.51.100.20", 2222),
            "198.51.100.20",
        ),
        (
            ("2001:db8::10", 22, 0, 0),
            "2001:db8::10",
        ),
        (
            ("2001:0DB8:0:0:0:0:0:10", 22, 0, 0),
            "2001:db8::10",
        ),
    ],
)
def test_extract_valid_peer_address(
    mock_ssh_connection,
    peer,
    expected,
):

    connection, client, transport = (
        mock_ssh_connection
    )

    transport.getpeername.return_value = peer

    result = extract_connected_peer_address(
        connection
    )

    assert result == expected

    client.get_transport.assert_called_once_with()

    transport.is_active.assert_called_once_with()

    transport.is_authenticated.assert_called_once_with()

    transport.getpeername.assert_called_once_with()


def test_peer_address_validation_logging(
    mock_ssh_connection,
    caplog,
):

    connection, _, _ = mock_ssh_connection

    with caplog.at_level(logging.INFO):

        extract_connected_peer_address(connection)

    assert (
        "[CONNECTED_PEER_ADDRESS_VALIDATED]"
        in caplog.text
    )


# SSH connection-state failures


def test_missing_ssh_client():

    connection = SimpleNamespace()

    with pytest.raises(
        PeerAddressError,
        match="SSH client is unavailable",
    ):

        extract_connected_peer_address(connection)


def test_null_ssh_client():

    connection = SimpleNamespace(
        remote_conn_pre=None
    )

    with pytest.raises(
        PeerAddressError,
        match="SSH client is unavailable",
    ):

        extract_connected_peer_address(connection)


def test_missing_ssh_transport(
    mock_ssh_connection,
):

    connection, client, transport = (
        mock_ssh_connection
    )

    client.get_transport.return_value = None

    with pytest.raises(
        PeerAddressError,
        match="SSH transport is unavailable",
    ):

        extract_connected_peer_address(connection)

    transport.getpeername.assert_not_called()


def test_inactive_ssh_transport(
    mock_ssh_connection,
):

    connection, _, transport = (
        mock_ssh_connection
    )

    transport.is_active.return_value = False

    with pytest.raises(
        PeerAddressError,
        match="SSH transport is inactive",
    ):

        extract_connected_peer_address(connection)

    transport.is_authenticated.assert_not_called()

    transport.getpeername.assert_not_called()


def test_unauthenticated_ssh_transport(
    mock_ssh_connection,
):

    connection, _, transport = (
        mock_ssh_connection
    )

    transport.is_authenticated.return_value = False

    with pytest.raises(
        PeerAddressError,
        match="SSH transport is not authenticated",
    ):

        extract_connected_peer_address(connection)

    transport.getpeername.assert_not_called()


# Malformed and unavailable peer information


@pytest.mark.parametrize(
    "peer",
    [
        None,
        "192.0.2.10",
        ["192.0.2.10", 22],
        (),
        ("192.0.2.10",),
        ("192.0.2.10", 22, 0),
        (12345, 22),
        ("unknown", 0),
        ("router.example", 22),
        ("999.999.999.999", 22),
        ("", 22),
    ],
)
def test_invalid_peer_address(
    mock_ssh_connection,
    peer,
    caplog,
):

    connection, _, transport = (
        mock_ssh_connection
    )

    transport.getpeername.return_value = peer

    with caplog.at_level(logging.INFO):

        with pytest.raises(PeerAddressError):

            extract_connected_peer_address(
                connection
            )

    assert (
        "[CONNECTED_PEER_ADDRESS_VALIDATED]"
        not in caplog.text
    )


def test_peer_address_exception_is_sanitized(
    mock_ssh_connection,
    caplog,
):

    connection, _, transport = (
        mock_ssh_connection
    )

    sensitive_marker = (
        "SYNTHETIC_SENSITIVE_SOCKET_DIAGNOSTIC"
    )

    transport.getpeername.side_effect = OSError(
        sensitive_marker
    )

    with caplog.at_level(logging.INFO):

        with pytest.raises(
            PeerAddressError
        ) as error:

            extract_connected_peer_address(
                connection
            )

    assert str(error.value) == (
        "SSH peer address could not be obtained."
    )

    assert sensitive_marker not in str(error.value)

    assert sensitive_marker not in caplog.text

    assert error.value.__suppress_context__ is True

    assert (
        "[CONNECTED_PEER_ADDRESS_VALIDATED]"
        not in caplog.text
    )


# Endpoint boundary hardening regression tests


@pytest.mark.parametrize(
    "endpoint",
    [
        "0x7f000001",
        "0x7f.0.0.1",
        "0x7f.0x0.0x0.0x1",
        "0xffffffff",
        "0X7F000001",
    ],
)
def test_reject_ambiguous_numeric_endpoint(
    endpoint,
    caplog,
):

    with caplog.at_level(logging.INFO):

        with pytest.raises(
            EndpointValidationError,
            match="Numeric management endpoint is invalid",
        ):

            validate_management_endpoint(endpoint)

    assert "[DNS_ENDPOINT_VALIDATED]" not in caplog.text

    assert "[IP_ENDPOINT_VALIDATED]" not in caplog.text


@pytest.mark.parametrize(
    "endpoint",
    [
        "127.0.0.1",
        "router-01.example",
        "0xrouter.example",
        "123.router.example",
    ],
)
def test_preserve_valid_endpoint_after_hardening(
    endpoint,
):

    assert validate_management_endpoint(
        endpoint
    ) == endpoint


# NS-ENDPOINT-F002: Peer port validation


@pytest.mark.parametrize(
    "port",
    [
        -1,
        0,
        65536,
        "22",
        True,
        False,
        None,
        22.0,
    ],
)
def test_reject_invalid_peer_port(
    mock_ssh_connection,
    port,
    caplog,
):

    connection, _, transport = (
        mock_ssh_connection
    )

    transport.getpeername.return_value = (
        "192.0.2.10",
        port,
    )

    with caplog.at_level(logging.INFO):

        with pytest.raises(
            PeerAddressError,
            match="SSH peer port is invalid",
        ):

            extract_connected_peer_address(
                connection
            )

    assert (
        "[CONNECTED_PEER_ADDRESS_VALIDATED]"
        not in caplog.text
    )


@pytest.mark.parametrize(
    "port",
    [1, 22, 65535],
)
def test_accept_valid_peer_port_boundaries(
    mock_ssh_connection,
    port,
):

    connection, _, transport = (
        mock_ssh_connection
    )

    transport.getpeername.return_value = (
        "192.0.2.10",
        port,
    )

    assert extract_connected_peer_address(
        connection
    ) == "192.0.2.10"


# NS-ENDPOINT-F003: Address-family consistency


@pytest.mark.parametrize(
    "peer, message",
    [
        (
            ("192.0.2.10", 22, 0, 0),
            "IPv4 peer address format is invalid",
        ),
        (
            ("2001:db8::10", 22),
            "IPv6 peer address format is invalid",
        ),
    ],
)
def test_reject_inconsistent_peer_address_family(
    mock_ssh_connection,
    peer,
    message,
    caplog,
):

    connection, _, transport = (
        mock_ssh_connection
    )

    transport.getpeername.return_value = peer

    with caplog.at_level(logging.INFO):

        with pytest.raises(
            PeerAddressError,
            match=message,
        ):

            extract_connected_peer_address(
                connection
            )

    assert (
        "[CONNECTED_PEER_ADDRESS_VALIDATED]"
        not in caplog.text
    )


# NS-ENDPOINT-F004: IPv6 scope restrictions


def test_reject_scoped_ipv6_peer_address(
    mock_ssh_connection,
):

    connection, _, transport = (
        mock_ssh_connection
    )

    transport.getpeername.return_value = (
        "fe80::1%eth0",
        22,
        0,
        2,
    )

    with pytest.raises(
        PeerAddressError,
        match="Scoped SSH peer addresses are unsupported",
    ):

        extract_connected_peer_address(connection)


@pytest.mark.parametrize(
    "scope_id",
    [
        -1,
        1,
        2,
        "0",
        False,
        None,
    ],
)
def test_reject_unsupported_ipv6_scope_id(
    mock_ssh_connection,
    scope_id,
):

    connection, _, transport = (
        mock_ssh_connection
    )

    transport.getpeername.return_value = (
        "2001:db8::10",
        22,
        0,
        scope_id,
    )

    with pytest.raises(
        PeerAddressError,
        match="IPv6 peer scope is unsupported",
    ):

        extract_connected_peer_address(connection)


# IPv6 flow-information validation


@pytest.mark.parametrize(
    "flow_info",
    [
        -1,
        0x100000,
        "0",
        False,
        None,
        1.5,
    ],
)
def test_reject_invalid_ipv6_flow_information(
    mock_ssh_connection,
    flow_info,
):

    connection, _, transport = (
        mock_ssh_connection
    )

    transport.getpeername.return_value = (
        "2001:db8::10",
        22,
        flow_info,
        0,
    )

    with pytest.raises(
        PeerAddressError,
        match="IPv6 peer flow information is invalid",
    ):

        extract_connected_peer_address(connection)


@pytest.mark.parametrize(
    "flow_info",
    [
        0,
        1,
        0xFFFFF,
    ],
)
def test_accept_valid_ipv6_flow_information(
    mock_ssh_connection,
    flow_info,
):

    connection, _, transport = (
        mock_ssh_connection
    )

    transport.getpeername.return_value = (
        "2001:db8::10",
        22,
        flow_info,
        0,
    )

    assert extract_connected_peer_address(
        connection
    ) == "2001:db8::10"
