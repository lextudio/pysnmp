"""A request must end even if the agent answers it with nonsense."""

import asyncio

import pytest
from pyasn1.codec.ber import decoder, encoder

from pysnmp.hlapi.v1arch import asyncio as v1arch
from pysnmp.hlapi.v3arch import asyncio as v3arch
from pysnmp.proto.api import v1

SYS_DESCR = (1, 3, 6, 1, 2, 1, 1, 1, 0)


class FakeAgent(asyncio.DatagramProtocol):
    """Answers any SNMPv1 request with the given error-index octet."""

    def __init__(self, error_index):
        self.error_index = error_index

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, address):
        request, _ = decoder.decode(data, asn1Spec=v1.Message())
        response = v1.apiMessage.get_response(request)
        pdu = v1.apiMessage.get_pdu(response)
        v1.apiPDU.set_error_status(pdu, 5)
        v1.apiPDU.set_error_index(pdu, 1)
        message = bytearray(encoder.encode(response))
        message[message.index(b"\x02\x01\x05\x02\x01\x01") + 5] = self.error_index
        self.transport.sendto(bytes(message), address)


async def _get_v3arch(address):
    snmp_engine = v3arch.SnmpEngine()
    try:
        return await v3arch.get_cmd(
            snmp_engine,
            v3arch.CommunityData("public", mpModel=0),
            await v3arch.UdpTransportTarget.create(address, timeout=1, retries=0),
            v3arch.ContextData(),
            v3arch.ObjectType(v3arch.ObjectIdentity(SYS_DESCR)),
        )
    finally:
        snmp_engine.close_dispatcher()


async def _get_v1arch(address):
    with v1arch.SnmpDispatcher() as dispatcher:
        return await v1arch.get_cmd(
            dispatcher,
            v1arch.CommunityData("public", mpModel=0),
            await v1arch.UdpTransportTarget.create(address, timeout=1, retries=0),
            v1arch.ObjectType(v1arch.ObjectIdentity(SYS_DESCR)),
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("get", [_get_v3arch, _get_v1arch])
@pytest.mark.parametrize("error_index", [1, 99, 0xFF])
async def test_request_ends(get, error_index):
    transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
        lambda: FakeAgent(error_index), local_addr=("127.0.0.1", 0)
    )
    try:
        error_indication, error_status, _, _ = await asyncio.wait_for(
            get(transport.get_extra_info("sockname")), 10
        )
        assert error_indication or error_status
    finally:
        transport.close()
