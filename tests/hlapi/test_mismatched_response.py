"""Only the answer to a request may end it."""

import asyncio

import pytest
from pyasn1.codec.ber import decoder, encoder

from pysnmp.hlapi.v1arch import asyncio as v1arch
from pysnmp.hlapi.v3arch import asyncio as v3arch
from pysnmp.proto.api import v1, v2c

SYS_DESCR = (1, 3, 6, 1, 2, 1, 1, 1, 0)


class FakeAgent(asyncio.DatagramProtocol):
    """Answers any SNMPv2c request with a message that is wrong in one way."""

    def __init__(self, flaw):
        self.flaw = flaw

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, address):
        request, _ = decoder.decode(data, asn1Spec=v2c.Message())
        request_id = v2c.apiPDU.get_request_id(v2c.apiMessage.get_pdu(request))

        api = v1 if self.flaw == "version" else v2c
        if self.flaw == "request":
            pdu = api.GetRequestPDU()
        else:
            pdu = api.GetResponsePDU()
        api.apiPDU.set_defaults(pdu)
        api.apiPDU.set_request_id(pdu, request_id)
        api.apiPDU.set_varbinds(pdu, [(SYS_DESCR, api.OctetString("forged"))])

        message = api.Message()
        api.apiMessage.set_defaults(message)
        api.apiMessage.set_community(
            message, "other" if self.flaw == "community" else "public"
        )
        api.apiMessage.set_pdu(message, pdu)

        if self.flaw == "truncated":
            self.transport.sendto(b"\x30\x05\x02\x01\x01\x04\x00", address)
        elif self.flaw == "unknown-version":
            data = bytearray(encoder.encode(message))
            data[data.index(b"\x02\x01\x01") + 2] = 59
            self.transport.sendto(bytes(data), address)
        else:
            self.transport.sendto(encoder.encode(message), address)


async def _get_v3arch(address):
    snmp_engine = v3arch.SnmpEngine()
    try:
        return await v3arch.get_cmd(
            snmp_engine,
            v3arch.CommunityData("public"),
            await v3arch.UdpTransportTarget.create(address, timeout=0.5, retries=0),
            v3arch.ContextData(),
            v3arch.ObjectType(v3arch.ObjectIdentity(SYS_DESCR)),
        )
    finally:
        snmp_engine.close_dispatcher()


async def _get_v1arch(address):
    with v1arch.SnmpDispatcher() as dispatcher:
        return await v1arch.get_cmd(
            dispatcher,
            v1arch.CommunityData("public"),
            await v1arch.UdpTransportTarget.create(address, timeout=0.5, retries=0),
            v1arch.ObjectType(v1arch.ObjectIdentity(SYS_DESCR)),
        )


async def _get(get, flaw):
    transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
        lambda: FakeAgent(flaw), local_addr=("127.0.0.1", 0)
    )
    try:
        return await asyncio.wait_for(get(transport.get_extra_info("sockname")), 10)
    finally:
        transport.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("get", [_get_v3arch, _get_v1arch])
@pytest.mark.parametrize(
    "flaw", ["community", "version", "request", "truncated", "unknown-version"]
)
async def test_mismatched_response_is_ignored(get, flaw):
    error_indication, _, _, var_binds = await _get(get, flaw)

    assert "timeout" in str(error_indication)
    assert not var_binds


@pytest.mark.asyncio
@pytest.mark.parametrize("get", [_get_v3arch, _get_v1arch])
async def test_matching_response_is_accepted(get):
    error_indication, _, _, var_binds = await _get(get, None)

    assert error_indication is None
    assert str(var_binds[0][1]) == "forged"
