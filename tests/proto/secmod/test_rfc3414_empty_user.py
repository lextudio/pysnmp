"""An empty USM user name must not deliver anything to the application.

See GHSA-q555-c8mm-99cj.
"""

import asyncio
import socket

import pytest
from pyasn1.codec.ber import encoder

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
from pysnmp.proto.api import v2c
from pysnmp.proto.mpmod.rfc3412 import ScopedPDU, SNMPv3Message
from pysnmp.proto.secmod.rfc3414.service import UsmSecurityParameters

FOREIGN_ENGINE_ID = b"\x80\x00\x1f\x88\x04evil-engine"


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _packet(pdu, user, flags, engine_id):
    message = SNMPv3Message()
    message["msgVersion"] = 3
    header = message["msgGlobalData"]
    header["msgID"] = 1
    header["msgMaxSize"] = 65507
    header["msgFlags"] = bytes([flags])
    header["msgSecurityModel"] = 3

    parameters = UsmSecurityParameters()
    digest = b"\0" * 12 if flags & 1 else b""
    for position, value in enumerate([engine_id, 1, 1, user, digest, b""]):
        parameters.setComponentByPosition(position, value)
    message["msgSecurityParameters"] = encoder.encode(parameters)

    scoped_pdu = ScopedPDU()
    scoped_pdu["contextEngineId"] = engine_id
    scoped_pdu["contextName"] = b""
    scoped_pdu["data"].setComponentByType(
        pdu.tagSet,
        pdu,
        verifyConstraints=False,
        matchTags=False,
        matchConstraints=False,
    )
    message["msgData"].setComponentByPosition(
        0,
        scoped_pdu,
        verifyConstraints=False,
        matchTags=False,
        matchConstraints=False,
    )
    return encoder.encode(message)


def _notification(pdu_class):
    pdu = pdu_class()
    v2c.apiTrapPDU.set_defaults(pdu)
    v2c.apiTrapPDU.set_varbinds(
        pdu,
        [
            ((1, 3, 6, 1, 2, 1, 1, 3, 0), rfc1902.TimeTicks(1)),
            (
                (1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0),
                rfc1902.ObjectIdentifier((1, 3, 6, 1, 6, 3, 1, 1, 5, 1)),
            ),
        ],
    )
    return pdu


async def _receiver(port, delivered):
    snmp_engine = engine.SnmpEngine()
    config.add_transport(
        snmp_engine,
        udp.DOMAIN_NAME,
        udp.UdpTransport().open_server_mode(("127.0.0.1", port)),
    )
    config.add_v3_user(
        snmp_engine,
        "auth-user",
        config.USM_AUTH_HMAC96_SHA,
        "authkey123",
        securityEngineId=rfc1902.OctetString(FOREIGN_ENGINE_ID),
    )
    config.add_v3_user(
        snmp_engine, "inform-user", config.USM_AUTH_HMAC96_SHA, "authkey123"
    )
    ntfrcv.NotificationReceiver(snmp_engine, lambda *args: delivered.append(args))
    await asyncio.sleep(0.1)
    return snmp_engine


@pytest.mark.asyncio
@pytest.mark.parametrize("flags", [0, 1], ids=["noAuth", "forgedAuth"])
@pytest.mark.parametrize(
    "pdu_class", [v2c.SNMPv2TrapPDU, v2c.InformRequestPDU], ids=["trap", "inform"]
)
@pytest.mark.parametrize("local_engine", [False, True], ids=["foreign", "local"])
async def test_empty_user_notification_is_not_delivered(flags, pdu_class, local_engine):
    port = _free_port()
    delivered = []
    receiver = await _receiver(port, delivered)
    try:
        engine_id = FOREIGN_ENGINE_ID
        if local_engine:
            (engine_id_object,) = receiver.get_mib_builder().import_symbols(
                "__SNMP-FRAMEWORK-MIB", "snmpEngineID"
            )
            engine_id = engine_id_object.syntax.asOctets()

        packet = _packet(_notification(pdu_class), b"", flags, engine_id)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(packet, ("127.0.0.1", port))
        await asyncio.sleep(0.3)

        assert not delivered
    finally:
        receiver.close_dispatcher()


@pytest.mark.asyncio
async def test_inform_still_works_through_engine_discovery():
    port = _free_port()
    delivered = []
    receiver = await _receiver(port, delivered)
    sender = SnmpEngine()
    try:
        error_indication, error_status, _, _ = await send_notification(
            sender,
            UsmUserData(
                "inform-user", "authkey123", authProtocol=config.USM_AUTH_HMAC96_SHA
            ),
            await UdpTransportTarget.create(("127.0.0.1", port)),
            ContextData(),
            "inform",
            NotificationType(ObjectIdentity("1.3.6.1.6.3.1.1.5.1")),
        )

        assert not error_indication
        assert not error_status
        assert len(delivered) == 1
    finally:
        sender.close_dispatcher()
        receiver.close_dispatcher()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "pdu_class", [v2c.SNMPv2TrapPDU, v2c.InformRequestPDU], ids=["trap", "inform"]
)
@pytest.mark.parametrize("local_engine", [False, True], ids=["foreign", "local"])
async def test_unknown_user_notification_is_not_delivered(pdu_class, local_engine):
    """Only a Report may name a user that is not known for its engine."""
    port = _free_port()
    delivered = []
    receiver = await _receiver(port, delivered)
    try:
        engine_id = FOREIGN_ENGINE_ID
        if local_engine:
            (engine_id_object,) = receiver.get_mib_builder().import_symbols(
                "__SNMP-FRAMEWORK-MIB", "snmpEngineID"
            )
            engine_id = engine_id_object.syntax.asOctets()

        packet = _packet(_notification(pdu_class), b"nobody", 0, engine_id)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(packet, ("127.0.0.1", port))
        await asyncio.sleep(0.3)

        assert not delivered
    finally:
        receiver.close_dispatcher()
