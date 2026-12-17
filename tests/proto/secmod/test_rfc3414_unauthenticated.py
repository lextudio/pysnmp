"""Unauthenticated datagrams must not leave state behind or steer a manager."""

import asyncio
import importlib.util
import pathlib

import pytest

from pysnmp.carrier.asyncio.dgram import udp
from pysnmp.entity import config, engine
from pysnmp.entity.rfc3413 import cmdrsp, context, ntfrcv
from pysnmp.hlapi.v3arch.asyncio import (
    ContextData,
    ObjectIdentity,
    ObjectType,
    SnmpEngine,
    UdpTransportTarget,
    UsmUserData,
    get_cmd,
)
from pysnmp.proto import rfc1902
from pysnmp.proto.api import v2c

# reuse the datagram builders of the neighbouring module
_spec = importlib.util.spec_from_file_location(
    "usm_packets", pathlib.Path(__file__).with_name("test_rfc3414_empty_user.py")
)
packets = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(packets)

USM_STATS_UNKNOWN_ENGINE_IDS = (1, 3, 6, 1, 6, 3, 15, 1, 1, 4, 0)


def _engine_on_loopback():
    snmp_engine = engine.SnmpEngine()
    transport = udp.UdpTransport().open_server_mode(("127.0.0.1", 0))
    config.add_transport(snmp_engine, udp.DOMAIN_NAME, transport)
    return snmp_engine, transport


@pytest.mark.asyncio
async def test_unauthenticated_messages_leave_no_timeline():
    receiver, _ = _engine_on_loopback()
    ntfrcv.NotificationReceiver(receiver, lambda *args: None)
    try:
        for index in range(20):
            receiver.message_dispatcher.receive_message(
                receiver,
                udp.DOMAIN_NAME,
                ("127.0.0.1", 1),
                packets._packet(
                    packets._notification(v2c.SNMPv2TrapPDU),
                    b"",
                    0,
                    b"\x80\x00\x1f\x88\x04" + bytes([index]),
                ),
            )

        timeline = receiver.security_models[3]._SnmpUSMSecurityModel__timeline
        assert not timeline
    finally:
        receiver.close_dispatcher()


@pytest.mark.asyncio
async def test_unsolicited_report_does_not_break_the_first_request():
    agent, transport = _engine_on_loopback()
    config.add_v3_user(agent, "u", config.USM_AUTH_HMAC96_SHA, "authkey123")
    config.add_vacm_user(agent, 3, "u", "authNoPriv", (1, 3, 6))
    cmdrsp.GetCommandResponder(agent, context.SnmpContext(agent))
    manager = SnmpEngine()

    async def get(address):
        error_indication, error_status, _, _ = await get_cmd(
            manager,
            UsmUserData("u", "authkey123", authProtocol=config.USM_AUTH_HMAC96_SHA),
            await UdpTransportTarget.create(address, timeout=1, retries=0),
            ContextData(),
            ObjectType(ObjectIdentity("1.3.6.1.2.1.1.1.0")),
        )
        return error_indication or error_status or None

    try:
        await asyncio.sleep(0.1)
        address = transport.transport.get_extra_info("sockname")

        # opens the client transport without talking to the agent
        await get(("127.0.0.1", packets._free_port()))

        report = v2c.ReportPDU()
        v2c.apiPDU.set_defaults(report)
        v2c.apiPDU.set_varbinds(
            report, [(USM_STATS_UNKNOWN_ENGINE_IDS, rfc1902.Counter32(1))]
        )
        try:
            manager.message_dispatcher.receive_message(
                manager,
                udp.DOMAIN_NAME,
                address,
                packets._packet(report, b"", 0, b"\x80\x00\x1f\x88\x04spoofed"),
            )
        except Exception:
            pass  # an unmatched message ID is reported to the caller

        assert await get(address) is None

        # discovery alone synchronized the clocks, no second round trip
        (not_in_time,) = agent.get_mib_builder().import_symbols(
            "__SNMP-USER-BASED-SM-MIB", "usmStatsNotInTimeWindows"
        )
        assert not_in_time.syntax == 0
    finally:
        manager.close_dispatcher()
        agent.close_dispatcher()
