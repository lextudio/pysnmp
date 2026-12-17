"""Tests for TCP asyncio stream transport."""

import asyncio
import socket
import struct
from unittest import mock

import pytest

from pysnmp.carrier.asyncio.stream.base import (
    StreamAsyncioProtocol,
    _TcpConnectionProtocol,
    _parse_ber_length,
)
from pysnmp.carrier.asyncio.stream.tcp import (
    SNMP_TCP_DOMAIN,
    TcpAsyncioTransport,
    TcpTransportAddress,
)


# ---------------------------------------------------------------------------
# _parse_ber_length
# ---------------------------------------------------------------------------


def test_parse_ber_length_short_form():
    data = bytes([0x30, 5, 0, 0, 0, 0, 0])
    total, header = _parse_ber_length(data)
    assert total == 7
    assert header == 2


def test_parse_ber_length_long_form_1_byte():
    data = bytes([0x30, 0x81, 10]) + bytes(10)
    total, header = _parse_ber_length(data)
    assert total == 13
    assert header == 3


def test_parse_ber_length_long_form_2_bytes():
    length = 300
    data = bytes([0x30, 0x82]) + struct.pack(">H", length) + bytes(length)
    total, header = _parse_ber_length(data)
    assert total == 4 + length
    assert header == 4


def test_parse_ber_length_returns_none_when_too_short():
    assert _parse_ber_length(b"") is None
    assert _parse_ber_length(bytes([0x30])) is None
    # long form but not enough length bytes
    assert _parse_ber_length(bytes([0x30, 0x82, 0x01])) is None


# ---------------------------------------------------------------------------
# TcpTransportAddress / SNMP_TCP_DOMAIN
# ---------------------------------------------------------------------------


def test_tcp_domain_oid():
    assert SNMP_TCP_DOMAIN == (1, 3, 6, 1, 6, 1, 3)


def test_tcp_transport_address():
    addr = TcpTransportAddress(("127.0.0.1", 161))
    assert addr[0] == "127.0.0.1"
    assert addr[1] == 161


# ---------------------------------------------------------------------------
# StreamAsyncioProtocol
# ---------------------------------------------------------------------------


def test_normalize_address_wraps_tuple():
    loop = asyncio.new_event_loop()
    try:
        t = TcpAsyncioTransport(loop=loop)
        addr = t.normalize_address(("10.0.0.1", 161))
        assert isinstance(addr, TcpTransportAddress)
    finally:
        loop.close()


def test_normalize_address_idempotent():
    loop = asyncio.new_event_loop()
    try:
        t = TcpAsyncioTransport(loop=loop)
        orig = TcpTransportAddress(("10.0.0.1", 161))
        addr = t.normalize_address(orig)
        assert addr is orig
    finally:
        loop.close()


# ---------------------------------------------------------------------------
# BER framing via _TcpConnectionProtocol
# ---------------------------------------------------------------------------


def _make_ber_message(payload: bytes) -> bytes:
    """Wrap payload in a minimal BER SEQUENCE envelope."""
    length = len(payload)
    if length < 0x80:
        return bytes([0x30, length]) + payload
    elif length <= 0xFF:
        return bytes([0x30, 0x81, length]) + payload
    else:
        return bytes([0x30, 0x82]) + struct.pack(">H", length) + payload


def _make_transport_and_proto():
    loop = asyncio.new_event_loop()
    received = []
    transport = TcpAsyncioTransport(loop=loop)
    transport._callback_function = lambda t, addr, msg: received.append(msg)
    peer = TcpTransportAddress(("127.0.0.1", 12345))
    proto = _TcpConnectionProtocol(transport, peer)
    # Simulate connection_made without a real socket
    mock_transport = mock.Mock()
    mock_transport.get_extra_info.return_value = ("127.0.0.1", 12345)
    proto.connection_made(mock_transport)
    return loop, transport, proto, received


def test_single_complete_message_delivered():
    loop, transport, proto, received = _make_transport_and_proto()
    try:
        msg = _make_ber_message(b"\x02\x01\x00")  # simple payload
        proto.data_received(msg)
        loop.run_until_complete(asyncio.sleep(0))  # let call_soon fire
        assert len(received) == 1
        assert received[0] == msg
    finally:
        loop.close()


@pytest.mark.parametrize(
    "data",
    [
        b"\x30\x84\x7f\xff\xff\xff",  # 2 GB announced
        b"\x30\x83\x01\x00\x00",  # just over the limit
        b"\x30\x80\x02\x01\x00\x00\x00",  # indefinite length
        b"GET / HTTP/1.1\r\n",
    ],
)
def test_stream_without_a_valid_message_is_closed(data):
    loop, transport, proto, received = _make_transport_and_proto()
    try:
        good = _make_ber_message(b"\x02\x01\x00")
        proto.data_received(good + data)
        loop.run_until_complete(asyncio.sleep(0.01))
        proto._transport.close.assert_called_once_with()
        # whatever still arrives is not kept
        proto.data_received(b"A" * 100000)
        proto.data_received(good)
        assert len(proto._buffer) == 0
        loop.run_until_complete(asyncio.sleep(0))
        assert received == [good]
    finally:
        loop.close()


def test_longest_message_is_delivered():
    loop, transport, proto, received = _make_transport_and_proto()
    try:
        msg = _make_ber_message(bytes(transport.MAX_MESSAGE_SIZE - 4))
        for start in range(0, len(msg), 1000):
            proto.data_received(msg[start : start + 1000])
        loop.run_until_complete(asyncio.sleep(0))
        assert received == [msg]
        proto._transport.close.assert_not_called()
    finally:
        loop.close()


def test_many_messages_do_not_keep_others_waiting():
    loop, transport, proto, received = _make_transport_and_proto()
    try:
        message = _make_ber_message(b"\x02\x01\x00")
        proto.data_received(message * 500)
        loop.run_until_complete(asyncio.sleep(0))
        assert 0 < len(received) < 10
        # nothing more is read until these have been dealt with
        proto._transport.pause_reading.assert_called_once_with()
        proto._transport.resume_reading.assert_not_called()

        while len(received) < 500:
            loop.run_until_complete(asyncio.sleep(0))
        loop.run_until_complete(asyncio.sleep(0.01))
        assert received == [message] * 500
        proto._transport.resume_reading.assert_called_once_with()
    finally:
        loop.close()


def test_least_recently_used_connection_is_closed():
    async def run():
        received = []
        transport = TcpAsyncioTransport(loop=asyncio.get_running_loop())
        transport.MAX_CONNECTIONS = 3
        transport._callback_function = lambda t, addr, msg: received.append(addr)
        transport.open_server_mode(("127.0.0.1", 0))
        server = await transport._lport
        address = server.sockets[0].getsockname()
        message = _make_ber_message(b"\x02\x01\x00")

        peers = [await asyncio.open_connection(*address) for _ in range(3)]
        await asyncio.sleep(0.05)
        peers[0][1].write(message)
        await asyncio.sleep(0.05)
        peers.append(await asyncio.open_connection(*address))

        assert await asyncio.wait_for(peers[1][0].read(), 2) == b""
        assert len(transport._accepted) == 3
        peers[0][1].write(message)
        peers[3][1].write(message)
        await asyncio.sleep(0.05)
        assert len(received) == 3

        for _, writer in peers:
            writer.close()
        server.close()

    asyncio.run(run())


def test_peer_that_does_not_read_is_not_served_and_can_be_closed():
    async def run():
        transport = TcpAsyncioTransport(loop=asyncio.get_running_loop())
        transport.MAX_CONNECTIONS = 1
        answered = []

        def answer(owner, address, message):
            answered.append(message)
            owner.send_message(bytes(50000), address)

        transport._callback_function = answer
        transport.open_server_mode(("127.0.0.1", 0))
        server = await transport._lport
        address = server.sockets[0].getsockname()
        message = _make_ber_message(b"\x02\x01\x00")

        with socket.create_connection(address) as peer:
            peer.sendall(message * 1000)
            await asyncio.sleep(0.3)
            (connection,) = transport._accepted
            assert 0 < len(answered) < 200
            served = len(answered)
            await asyncio.sleep(0.1)
            assert len(answered) == served
            assert connection._transport.get_write_buffer_size() < 200000

            # it goes on once the peer reads
            peer.setblocking(False)
            received = 0
            while received < 50000 * 300:
                received += len(await transport.loop.sock_recv(peer, 1000000))
            assert len(answered) > served
            await asyncio.sleep(0.1)

            # something unread does not keep the connection open
            assert connection._transport.get_write_buffer_size() > 0
            _, writer = await asyncio.open_connection(*address)
            await asyncio.sleep(0.1)
            assert connection not in transport._accepted
            assert connection not in transport._connections.values()
            assert connection._transport is None  # the connection is lost
            writer.close()
        server.close()

    asyncio.run(run())


def test_peer_that_has_gone_is_not_called_back():
    async def run():
        transport = TcpAsyncioTransport(loop=asyncio.get_running_loop())
        answered = []

        def answer(owner, address, message):
            answered.append(message)
            owner.send_message(b"answer", address)

        transport._callback_function = answer
        transport.open_server_mode(("127.0.0.1", 0))
        server = await transport._lport
        message = _make_ber_message(b"\x02\x01\x00")
        with mock.patch.object(transport.loop, "create_connection") as connect:
            with socket.create_connection(server.sockets[0].getsockname()) as peer:
                peer.sendall(message * 500)
            await asyncio.sleep(0.3)
            connect.assert_not_called()
        assert answered == [message] * 500
        assert not transport._connections and not transport._accepted
        server.close()

    asyncio.run(run())


def test_both_sides_sending_a_lot_do_not_block_each_other():
    async def run():
        loop = asyncio.get_running_loop()
        size, count = 60000, 400
        server, client = (TcpAsyncioTransport(loop=loop) for _ in range(2))
        message = _make_ber_message(bytes(size))
        received = []
        server._callback_function = lambda owner, address, message: (
            owner.send_message(message, address)
        )
        client._callback_function = lambda owner, address, message: received.append(
            len(message)
        )
        server.open_server_mode(("127.0.0.1", 0))
        listener = await server._lport
        address = listener.sockets[0].getsockname()
        for _ in range(count):
            client.send_message(message, address)

        async def wait():
            while len(received) < count:
                await asyncio.sleep(0.01)

        await asyncio.wait_for(wait(), 20)
        for connection in (*client._connections.values(), *server._accepted):
            connection.close()
        listener.close()

    asyncio.run(run())


def test_peer_is_reached_by_host_name():
    async def run():
        received = asyncio.get_running_loop().create_future()

        async def serve(reader, writer):
            received.set_result(await reader.read(100))
            writer.close()

        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        transport = TcpAsyncioTransport(loop=asyncio.get_running_loop())
        port = server.sockets[0].getsockname()[1]
        transport.send_message(b"hello", ("localhost", port))
        assert await asyncio.wait_for(received, 2) == b"hello"
        await asyncio.sleep(0.05)
        assert not transport._connections
        server.close()

    asyncio.run(run())


def test_messages_for_a_peer_that_is_down_are_dropped():
    async def run():
        with socket.socket() as unused:
            unused.bind(("127.0.0.1", 0))
            address = unused.getsockname()
        transport = TcpAsyncioTransport(loop=asyncio.get_running_loop())
        with mock.patch.object(
            transport.loop, "create_connection", wraps=transport.loop.create_connection
        ) as connect:
            transport.send_message(b"first", address)
            transport.send_message(b"second", address)
            assert len(transport._pending_writes) == 2
            assert connect.call_count == 1
            while transport._connect_tasks:
                await asyncio.sleep(0.01)
        assert transport._pending_writes == []
        assert not transport._connecting

    asyncio.run(run())


def test_fragmented_message_buffered_then_delivered():
    loop, transport, proto, received = _make_transport_and_proto()
    try:
        payload = b"\x00" * 10
        msg = _make_ber_message(payload)
        half = len(msg) // 2
        proto.data_received(msg[:half])
        loop.run_until_complete(asyncio.sleep(0))
        assert received == [], "incomplete message should not be delivered"
        proto.data_received(msg[half:])
        loop.run_until_complete(asyncio.sleep(0))
        assert len(received) == 1
        assert received[0] == msg
    finally:
        loop.close()


def test_two_messages_in_one_chunk_both_delivered():
    loop, transport, proto, received = _make_transport_and_proto()
    try:
        msg1 = _make_ber_message(b"\x01\x02\x03")
        msg2 = _make_ber_message(b"\x04\x05\x06")
        proto.data_received(msg1 + msg2)
        loop.run_until_complete(asyncio.sleep(0))
        assert len(received) == 2
        assert received[0] == msg1
        assert received[1] == msg2
    finally:
        loop.close()


# ---------------------------------------------------------------------------
# Deprecated attribute access
# ---------------------------------------------------------------------------


def test_deprecated_attribute_raises_warning():
    loop = asyncio.new_event_loop()
    try:
        t = TcpAsyncioTransport(loop=loop)
        with pytest.warns(DeprecationWarning, match="openClientMode"):
            method = t.openClientMode
        assert method == t.open_client_mode
    finally:
        loop.close()


def test_unknown_attribute_raises_attribute_error():
    loop = asyncio.new_event_loop()
    try:
        t = TcpAsyncioTransport(loop=loop)
        with pytest.raises(AttributeError):
            _ = t.no_such_attribute
    finally:
        loop.close()


# ---------------------------------------------------------------------------
# open_server_mode / close_transport (integration, real loop)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_open_server_mode_and_close():
    loop = asyncio.get_event_loop()
    t = TcpAsyncioTransport(loop=loop)
    t._callback_function = mock.Mock()
    t.open_server_mode(iface=("127.0.0.1", 0))
    # Allow the server future to complete
    await asyncio.sleep(0.05)
    t.close_transport()


@pytest.mark.asyncio
async def test_connect_send_receive():
    """End-to-end: client sends one message; server receives it."""
    loop = asyncio.get_event_loop()

    server_received = []

    def on_recv(transport, addr, msg):
        server_received.append(msg)

    # Server
    server = TcpAsyncioTransport(loop=loop)
    server._callback_function = on_recv
    server.open_server_mode(iface=("127.0.0.1", 0))
    await asyncio.sleep(0.05)

    # Determine the port the server bound to
    server_future = server._lport
    srv_obj = await server_future
    server._server = srv_obj
    port = srv_obj.sockets[0].getsockname()[1]

    # Client
    client = TcpAsyncioTransport(loop=loop)
    client._callback_function = mock.Mock()

    payload = b"\x02\x01\x00" * 3
    msg = _make_ber_message(payload)
    client.send_message(msg, ("127.0.0.1", port))
    await asyncio.sleep(0.2)

    assert len(server_received) == 1
    assert server_received[0] == msg

    client.close_transport()
    server.close_transport()
