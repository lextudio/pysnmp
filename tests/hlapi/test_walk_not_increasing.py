"""A walk must end when the agent does not move on."""

import asyncio

import pytest
from pyasn1.codec.ber import decoder, encoder

from pysnmp.hlapi.v1arch import asyncio as v1arch
from pysnmp.hlapi.v3arch import asyncio as v3arch
from pysnmp.proto import errind
from pysnmp.proto.api import v2c

SYSTEM = (1, 3, 6, 1, 2, 1, 1)
FIRST = SYSTEM + (1, 0)
SECOND = SYSTEM + (2, 0)


class FakeAgent(asyncio.DatagramProtocol):
    """Answers GETNEXT and GETBULK with names that do not increase."""

    def __init__(self, mode):
        self.mode = mode
        self.requests = 0

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, address):
        self.requests += 1
        request, _ = decoder.decode(data, asn1Spec=v2c.Message())
        request_pdu = v2c.apiMessage.get_pdu(request)
        if request_pdu.tagSet == v2c.GetBulkRequestPDU.tagSet:
            name = tuple(v2c.apiBulkPDU.get_varbinds(request_pdu)[0][0])
        else:
            name = tuple(v2c.apiPDU.get_varbinds(request_pdu)[0][0])

        if self.mode == "same":
            names = [name]
        elif self.mode == "back":
            names = [name[:-1]]
        elif self.mode == "alternate":
            names = [SECOND if name == FIRST else FIRST]
        else:  # "descending"
            names = [SYSTEM + (9 - i, 0) for i in range(5)]

        pdu = v2c.GetResponsePDU()
        v2c.apiPDU.set_defaults(pdu)
        v2c.apiPDU.set_request_id(pdu, v2c.apiPDU.get_request_id(request_pdu))
        v2c.apiPDU.set_varbinds(pdu, [(n, v2c.Integer(1)) for n in names])

        message = v2c.Message()
        v2c.apiMessage.set_defaults(message)
        v2c.apiMessage.set_community(message, "public")
        v2c.apiMessage.set_pdu(message, pdu)
        self.transport.sendto(encoder.encode(message), address)


async def _collect(walk, limit=50):
    results = []
    async for result in walk:
        results.append(result)
        if len(results) >= limit:
            break
    return results


async def _walk_v1arch(address, bulk, **options):
    with v1arch.SnmpDispatcher() as dispatcher:
        target = await v1arch.UdpTransportTarget.create(address, timeout=1, retries=0)
        start = v1arch.ObjectType(v1arch.ObjectIdentity(SYSTEM))
        args = (dispatcher, v1arch.CommunityData("public"), target)
        if bulk:
            walk = v1arch.bulk_walk_cmd(*args, 0, 5, start, **options)
        else:
            walk = v1arch.walk_cmd(*args, start, **options)
        return await _collect(walk)


async def _walk_v3arch(address, bulk, **options):
    snmp_engine = v3arch.SnmpEngine()
    try:
        target = await v3arch.UdpTransportTarget.create(address, timeout=1, retries=0)
        start = v3arch.ObjectType(v3arch.ObjectIdentity(SYSTEM))
        args = (
            snmp_engine,
            v3arch.CommunityData("public"),
            target,
            v3arch.ContextData(),
        )
        if bulk:
            walk = v3arch.bulk_walk_cmd(*args, 0, 5, start, **options)
        else:
            walk = v3arch.walk_cmd(*args, start, **options)
        return await _collect(walk)
    finally:
        snmp_engine.close_dispatcher()


async def _run(walk, mode, bulk, **options):
    agent = FakeAgent(mode)
    transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
        lambda: agent, local_addr=("127.0.0.1", 0)
    )
    try:
        results = await asyncio.wait_for(
            walk(transport.get_extra_info("sockname"), bulk, **options), 30
        )
        return results, agent.requests
    finally:
        transport.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("walk", [_walk_v3arch, _walk_v1arch])
@pytest.mark.parametrize("bulk", [False, True])
@pytest.mark.parametrize("mode", ["same", "back", "alternate", "descending"])
async def test_walk_ends(walk, bulk, mode):
    results, requests = await _run(walk, mode, bulk)

    assert requests <= 3
    assert isinstance(results[-1][0], errind.OidNotIncreasing)
    assert all(result[0] is None for result in results[:-1])


@pytest.mark.asyncio
@pytest.mark.parametrize("walk", [_walk_v3arch, _walk_v1arch])
@pytest.mark.parametrize("bulk", [False, True])
async def test_walk_goes_on_when_asked_to(walk, bulk):
    results, requests = await _run(
        walk, "alternate", bulk, ignoreNonIncreasingOid=True, maxCalls=6
    )

    assert requests == 6
    assert all(result[0] is None for result in results)
