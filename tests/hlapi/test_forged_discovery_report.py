"""A forged Report must not keep a manager from its agent."""

import asyncio

import pytest

from pysnmp.hlapi.v3arch.asyncio import (
    USM_AUTH_HMAC96_SHA,
    USM_PRIV_CFB128_AES,
    ContextData,
    ObjectIdentity,
    ObjectType,
    SnmpEngine,
    UdpTransportTarget,
    UsmUserData,
    get_cmd,
)
from tests.agent_context import AGENT_PORT, AgentContextManager


class ForgingRelay(asyncio.DatagramProtocol):
    """Relays between manager and agent.

    The first message of the agent, its answer to engine discovery, is
    preceded by a copy that names another engine.
    """

    def __init__(self, engine_id, where):
        self.engine_id = engine_id
        self.where = where
        self.forged = False
        self.manager = None

    def connection_made(self, transport):
        self.transport = transport

    def _forge(self, data):
        other = self.engine_id[:-1] + bytes([self.engine_id[-1] ^ 0xFF])
        if self.where == "both":
            return data.replace(self.engine_id, other)
        if self.where == "security":
            return data.replace(self.engine_id, other, 1)
        position = data.rindex(self.engine_id)
        return data[:position] + other + data[position + len(other) :]

    def datagram_received(self, data, address):
        if address[1] != AGENT_PORT:
            self.manager = address
            self.transport.sendto(data, ("127.0.0.1", AGENT_PORT))
            return

        if not self.forged and self.engine_id in data:
            self.forged = True
            self.transport.sendto(self._forge(data), self.manager)
        self.transport.sendto(data, self.manager)


@pytest.mark.asyncio
@pytest.mark.parametrize("where", ["both", "security", "context"])
async def test_manager_recovers_from_forged_engine_id(where):
    async with AgentContextManager() as agent:
        (engine_id,) = agent.get_mib_builder().import_symbols(
            "__SNMP-FRAMEWORK-MIB", "snmpEngineID"
        )
        relay = ForgingRelay(engine_id.syntax.asOctets(), where)
        transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: relay, local_addr=("127.0.0.1", 0)
        )
        manager = SnmpEngine()
        try:
            target = await UdpTransportTarget.create(
                transport.get_extra_info("sockname"), timeout=1, retries=1
            )
            for _ in range(2):
                error_indication, error_status, _, var_binds = await get_cmd(
                    manager,
                    UsmUserData(
                        "usr-sha-aes",
                        "authkey1",
                        "privkey1",
                        authProtocol=USM_AUTH_HMAC96_SHA,
                        privProtocol=USM_PRIV_CFB128_AES,
                    ),
                    target,
                    ContextData(),
                    ObjectType(ObjectIdentity("1.3.6.1.2.1.1.2.0")),
                )

                assert relay.forged
                assert error_indication is None
                assert not error_status
                assert str(var_binds[0][1]) == "1.3.6.1.4.1.20408"
        finally:
            manager.close_dispatcher()
            transport.close()
