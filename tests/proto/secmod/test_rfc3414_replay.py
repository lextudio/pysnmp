"""A receiver must not accept a notification again once it has gone stale."""

import asyncio
import socket
import time
import types

import pytest

from pysnmp.carrier.asyncio.dgram import udp
from pysnmp.entity import config, engine
from pysnmp.entity.rfc3413 import ntfrcv
from pysnmp.hlapi.v3arch.asyncio import (
    ContextData,
    NotificationType,
    ObjectIdentity,
    SnmpEngine,
    UdpTransportTarget,
    UsmUserData,
    send_notification,
)
from pysnmp.proto import rfc1902
from pysnmp.proto.secmod.rfc3414 import service

SENDER_ENGINE_ID = b"\x80\x00\x1f\x88\x04trap-sender"


@pytest.mark.asyncio
@pytest.mark.parametrize("privacy", [False, True], ids=["authNoPriv", "authPriv"])
async def test_stale_trap_replay_is_rejected(privacy, monkeypatch):
    clock = types.SimpleNamespace(offset=0)
    monkeypatch.setattr(
        service,
        "time",
        types.SimpleNamespace(time=lambda: time.time() + clock.offset),
    )

    keys = {"authKey": "authkey123", "authProtocol": config.USM_AUTH_HMAC96_SHA}
    if privacy:
        keys.update(privKey="privkey123", privProtocol=config.USM_PRIV_CFB128_AES)

    receiver = engine.SnmpEngine()
    transport = udp.UdpTransport().open_server_mode(("127.0.0.1", 0))
    config.add_transport(receiver, udp.DOMAIN_NAME, transport)
    config.add_v3_user(
        receiver,
        "trap-user",
        securityEngineId=rfc1902.OctetString(SENDER_ENGINE_ID),
        **keys,
    )
    delivered = []
    ntfrcv.NotificationReceiver(receiver, lambda *args: delivered.append(args))

    # stands between the two engines to capture the datagram
    tap = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    tap.bind(("127.0.0.1", 0))
    tap.setblocking(False)

    sender = SnmpEngine(snmpEngineID=rfc1902.OctetString(SENDER_ENGINE_ID))
    loop = asyncio.get_running_loop()
    try:
        await asyncio.sleep(0.1)
        address = transport.transport.get_extra_info("sockname")

        async def capture():
            await send_notification(
                sender,
                UsmUserData("trap-user", **keys),
                await UdpTransportTarget.create(tap.getsockname()),
                ContextData(),
                "trap",
                NotificationType(ObjectIdentity("1.3.6.1.6.3.1.1.5.1")),
            )
            return await asyncio.wait_for(loop.sock_recv(tap, 65507), 3)

        async def deliver(datagram):
            count = len(delivered)
            tap.sendto(datagram, address)
            await asyncio.sleep(0.3)
            return len(delivered) > count

        old = await capture()
        assert await deliver(old)

        # idle well past the time window
        clock.offset = 3600
        assert not await deliver(old)

        # a new message still gets through when the sender's clock was paused
        # meanwhile, e.g. along with its virtual machine
        await asyncio.sleep(1.1)
        assert await deliver(await capture())

        # a message ahead of our notion of the sender's clock is not stale
        clock.offset = -3600
        assert await deliver(await capture())
    finally:
        tap.close()
        sender.close_dispatcher()
        receiver.close_dispatcher()
