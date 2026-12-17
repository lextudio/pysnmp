#
# This file is part of pysnmp software.
#
# Copyright (C) 2024, LeXtudio Inc. <support@lextudio.com>
# License: https://www.pysnmp.com/pysnmp/license.html
#
"""
StreamAsyncioProtocol is a base class for asyncio stream (TCP) transport.

TCP is connection-oriented, so each peer connection is tracked separately.
BER message framing is used to extract complete SNMP messages from the stream.
"""

import asyncio
import sys
import traceback
import warnings

from pysnmp import debug
from pysnmp.carrier import error
from pysnmp.carrier.asyncio.base import AbstractAsyncioTransport
from pysnmp.carrier.asyncio.dispatch import cancel_and_drain
from pysnmp.carrier.base import AbstractTransportAddress


def _parse_ber_length(data: bytes) -> "tuple[int, int] | None":
    """Return (total_message_length, header_bytes) from a BER SEQUENCE header.

    Returns None if there are not enough bytes yet to determine the length.
    Raises ValueError if the data can not be the beginning of an SNMP message.
    """
    if data and data[0] != 0x30:
        raise ValueError("SNMP message does not begin with a SEQUENCE")
    if len(data) < 2:
        return None
    length_byte = data[1]
    if length_byte == 0x80:
        raise ValueError("SNMP message has an indefinite length")
    if length_byte < 0x80:
        # Short form: length is in this byte
        return 2 + length_byte, 2
    num_length_bytes = length_byte & 0x7F
    if len(data) < 2 + num_length_bytes:
        return None
    length = int.from_bytes(data[2 : 2 + num_length_bytes], "big")
    header = 2 + num_length_bytes
    return header + length, header


class _TcpConnectionProtocol(asyncio.Protocol):
    """Per-connection protocol handling for a single TCP connection."""

    def __init__(self, owner: "StreamAsyncioProtocol", peer_address):
        self._owner = owner
        self._peer_address = peer_address
        # What the peer is known by; a connection may be opened by host name
        self._names = set() if peer_address is None else {tuple(peer_address)}
        self._accepted = peer_address is None
        self._transport: "asyncio.Transport | None" = None
        self._buffer = bytearray()
        self._closing = False
        self._delivering = False
        self._paused = False
        self._writable = True

    def connection_made(self, transport: asyncio.Transport):
        self._transport = transport
        peer = transport.get_extra_info("peername")
        if peer:
            self._peer_address = self._owner.ADDRESS_TYPE(peer[:2])
            self._names.add(tuple(self._peer_address))
        self._owner._register_connection(self)
        debug.logger & debug.FLAG_IO and debug.logger(
            f"TCP connection_made: peer {self._peer_address!r}"
        )

    def data_received(self, data: bytes):
        if self._closing:
            return
        self._buffer += data
        self._owner._connection_used(self)
        self._schedule_delivery()

    def _schedule_delivery(self):
        if not self._delivering:
            self._delivering = True
            self._owner.loop.call_soon(self._deliver)

    def _message_length(self) -> "int | None":
        """Return the length of the next message once it is complete."""
        # A length takes 127 octets at most
        result = _parse_ber_length(bytes(self._buffer[:129]))
        if result is None:
            return None
        msg_len, _ = result
        if msg_len > self._owner.MAX_MESSAGE_SIZE:
            raise ValueError(f"SNMP message of {msg_len} octets is too long")
        return msg_len if len(self._buffer) >= msg_len else None

    def _deliver(self):
        """Pass one message on, and let others have their turn before the next.

        Otherwise a peer could keep everything else waiting with a single chunk
        of many small messages.
        """
        self._delivering = False
        if not self._writable:
            self._pause(True)
            return
        try:
            msg_len = self._message_length()
        except ValueError as exc:
            self._reject(str(exc))
            msg_len = None
        if msg_len is None:
            self._pause(False)
            if self._transport is None:
                self._owner._unregister_connection(self)
            return
        message = bytes(self._buffer[:msg_len])
        del self._buffer[:msg_len]
        self._pause(bool(self._buffer))
        self._schedule_delivery()

        debug.logger & debug.FLAG_IO and debug.logger(
            "TCP data_received: peer %r message %s"
            % (self._peer_address, debug.hexdump(message))
        )
        if self._owner._callback_function is not None:
            self._owner._callback_function(self._owner, self._peer_address, message)

    def pause_writing(self):
        # The peer does not read the responses, so do not produce more of them.
        # The side that has opened the connection always reads, or else both
        # could be waiting for each other.
        self._writable = not self._accepted

    def resume_writing(self):
        self._writable = True
        self._schedule_delivery()

    def _pause(self, paused: bool):
        """Stop reading while there are messages left to pass on."""
        if paused != self._paused and self._transport is not None:
            self._paused = paused
            if paused:
                self._transport.pause_reading()
            else:
                self._transport.resume_reading()

    def _reject(self, reason: str):
        """Close the connection: the next message can not be found any more."""
        debug.logger & debug.FLAG_IO and debug.logger(
            f"TCP data_received: closing peer {self._peer_address!r}: {reason}"
        )
        self.close()

    def close(self, abort: bool = False):
        """Close the connection and forget what has been received.

        Unless aborted, it stays open until the peer has read what is sent.
        """
        self._closing = True
        self._buffer.clear()
        if self._transport is not None:
            if abort:
                self._transport.abort()
            else:
                self._transport.close()

    def connection_lost(self, exc):
        debug.logger & debug.FLAG_IO and debug.logger(
            f"TCP connection_lost: peer {self._peer_address!r}"
        )
        self._transport = None
        self._owner._connection_lost(self)
        # The peer may have closed the connection right after its last message
        self._writable = True
        self._schedule_delivery()

    def send(self, data: bytes):
        if self._transport is not None:
            self._owner._connection_used(self)
            self._transport.write(data)


class StreamAsyncioProtocol(AbstractAsyncioTransport):
    """Base asyncio TCP stream transport, to be used with AsyncioDispatcher."""

    SOCK_FAMILY: int = 0
    ADDRESS_TYPE: type

    #: Longest message to accept. The peer announces the length before it is
    #: authenticated, and that much may have to be kept in memory.
    MAX_MESSAGE_SIZE: int = 65535

    #: How many connections to accept. The one that has not been used for the
    #: longest time is closed when there are more.
    MAX_CONNECTIONS: int = 200

    def __init__(self, sock=None, sockMap=None, loop=None):
        self._connections: "dict[tuple, _TcpConnectionProtocol]" = {}
        # accepted connections, the most recently used last
        self._accepted: "dict[_TcpConnectionProtocol, None]" = {}
        self._server: "asyncio.AbstractServer | None" = None
        self._client_proto: "_TcpConnectionProtocol | None" = None
        self._pending_writes: "list[tuple[bytes, tuple]]" = []
        self._lport = None
        self._connect_tasks: set = set()
        self._connecting: "set[tuple]" = set()
        if loop is None:
            try:
                loop = asyncio.get_event_loop()
            except RuntimeError:
                # Python 3.14 stopped creating an event loop implicitly. #240
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
        self.loop = loop

    def _register_connection(self, proto: _TcpConnectionProtocol):
        for name in proto._names:
            self._connections[name] = proto
        if proto._accepted:
            self._accepted[proto] = None
            if len(self._accepted) > self.MAX_CONNECTIONS:
                oldest = next(iter(self._accepted))
                self._unregister_connection(oldest)
                debug.logger & debug.FLAG_IO and debug.logger(
                    f"TCP too many connections, closing {oldest._peer_address!r}"
                )
                oldest.close(abort=True)
        # Flush any pending writes for this address
        remaining = []
        for msg, dest in self._pending_writes:
            if dest in proto._names:
                proto.send(msg)
            else:
                remaining.append((msg, dest))
        self._pending_writes = remaining

    def _unregister_connection(self, proto: _TcpConnectionProtocol):
        self._accepted.pop(proto, None)
        for name in proto._names:
            if self._connections.get(name) is proto:
                del self._connections[name]

    def _connection_lost(self, proto: _TcpConnectionProtocol):
        self._accepted.pop(proto, None)
        # A peer that has connected to this side is not called back with the
        # responses to its last messages, so it is still known until then
        if not proto._accepted:
            self._unregister_connection(proto)

    def _connection_used(self, proto: _TcpConnectionProtocol):
        if proto in self._accepted:
            del self._accepted[proto]
            self._accepted[proto] = None

    def _connect_done(self, key, task):
        """Forget what could not be sent, such as when the peer is down."""
        self._connect_tasks.discard(task)
        self._connecting.discard(key)
        self._pending_writes = [
            (msg, dest) for msg, dest in self._pending_writes if dest != key
        ]
        if not task.cancelled() and task.exception() is not None:
            debug.logger & debug.FLAG_IO and debug.logger(
                f"TCP connection to {key!r} failed: {task.exception()}"
            )

    def open_client_mode(self, iface=None, allow_broadcast=False):
        """Not used for TCP; connections are initiated per send_message."""
        return self

    def open_server_mode(self, iface=None, sock=None):
        """Start a TCP server listening on iface."""
        if iface is None and sock is None:
            raise error.CarrierError("either iface or sock is required")
        if self.loop.is_closed():
            raise error.CarrierError("Event loop is closed")
        try:
            coro = self.loop.create_server(
                lambda: _TcpConnectionProtocol(self, None),
                host=iface[0] if iface else None,
                port=iface[1] if iface else None,
                sock=sock,
                family=self.SOCK_FAMILY,
            )
            self._lport = asyncio.ensure_future(coro, loop=self.loop)
        except Exception:
            raise error.CarrierError(
                ";".join(traceback.format_exception(*sys.exc_info()))
            )
        return self

    def close_transport(self):
        """Close all connections and the server."""
        if self._lport is not None:
            cancel_and_drain(self._lport)
        if self._server is not None:
            self._server.close()
        for task in list(self._connect_tasks):
            cancel_and_drain(task)
        self._connect_tasks.clear()
        for proto in {*self._connections.values(), *self._accepted}:
            proto.close()
        self._connections.clear()
        self._accepted.clear()
        AbstractAsyncioTransport.close_transport(self)

    def send_message(self, outgoingMessage, transportAddress):
        """Send message to transportAddress, establishing a connection if needed."""
        addr = self.normalize_address(transportAddress)
        key = tuple(addr)
        debug.logger & debug.FLAG_IO and debug.logger(
            "TCP sendMessage: transportAddress %r outgoingMessage %s"
            % (addr, debug.hexdump(outgoingMessage))
        )
        if key in self._connections:
            self._connections[key].send(outgoingMessage)
        else:
            # Queue message and open a new connection
            self._pending_writes.append((outgoingMessage, key))
            if key in self._connecting:
                return
            try:
                coro = self.loop.create_connection(
                    lambda: _TcpConnectionProtocol(self, addr),
                    host=addr[0],
                    port=addr[1],
                    family=self.SOCK_FAMILY,
                )
                task = asyncio.ensure_future(coro, loop=self.loop)
                self._connect_tasks.add(task)
                self._connecting.add(key)
                task.add_done_callback(lambda task: self._connect_done(key, task))
            except Exception:
                raise error.CarrierError(
                    ";".join(traceback.format_exception(*sys.exc_info()))
                )

    def normalize_address(self, transportAddress):
        if not isinstance(transportAddress, self.ADDRESS_TYPE):
            transportAddress = self.ADDRESS_TYPE(transportAddress)
        return transportAddress

    deprecated_attributes = {
        "openClientMode": "open_client_mode",
        "openServerMode": "open_server_mode",
        "closeTransport": "close_transport",
        "sendMessage": "send_message",
        "normalizeAddr": "normalize_address",
    }

    def __getattr__(self, attr: str):
        if new_attr := self.deprecated_attributes.get(attr):
            warnings.warn(
                f"{attr} is deprecated. Please use {new_attr} instead.",
                DeprecationWarning,
                stacklevel=2,
            )
            return getattr(self, new_attr)
        raise AttributeError(
            f"class '{self.__class__.__name__}' has no attribute '{attr}'"
        )
