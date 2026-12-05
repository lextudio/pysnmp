"""An agent restarted with a new engine ID answers a stale request (#207)."""

import pytest
from pysnmp.hlapi.v3arch.asyncio import *
from tests.agent_context import AGENT_PORT, AgentContextManager

OLD_ENGINE_ID = bytes.fromhex("80004fb805aa00000001")
NEW_ENGINE_ID = bytes.fromhex("80004fb805bb00000002")


async def _get(snmpEngine, authData, retries=0):
    return await get_cmd(
        snmpEngine,
        authData,
        await UdpTransportTarget.create(("localhost", AGENT_PORT), retries=retries),
        ContextData(),
        ObjectType(ObjectIdentity("SNMPv2-MIB", "sysDescr", 0)),
    )


USERS = [
    pytest.param("usr-sha-none", "authkey1", None, id="authNoPriv"),
    pytest.param("usr-sha-aes", "authkey1", "privkey1", id="authPriv"),
]


def _user(user, auth_key, priv_key):
    kwargs = dict(authProtocol=USM_AUTH_HMAC96_SHA)
    if priv_key:
        kwargs.update(privKey=priv_key, privProtocol=USM_PRIV_CFB128_AES)
    return UsmUserData(user, auth_key, **kwargs)


def _unknown_engine_ids(agent):
    (counter,) = agent.get_mib_builder().import_symbols(
        "__SNMP-USER-BASED-SM-MIB", "usmStatsUnknownEngineIDs"
    )
    return int(counter.syntax)


async def _learn_old_engine_id(manager, authData):
    async with AgentContextManager(snmp_engine_id=OLD_ENGINE_ID):
        errorIndication, errorStatus, _, varBinds = await _get(manager, authData)
        assert errorIndication is None
        assert errorStatus == 0
        assert len(varBinds) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("user, auth_key, priv_key", USERS)
async def test_restarted_agent_reports_unknown_engine_id(user, auth_key, priv_key):
    authData = _user(user, auth_key, priv_key)

    with SnmpEngine() as manager:
        await _learn_old_engine_id(manager, authData)

        async with AgentContextManager(snmp_engine_id=NEW_ENGINE_ID) as agent:
            assert _unknown_engine_ids(agent) == 0
            await _get(manager, authData)

            # The stale request got usmStatsUnknownEngineIDs, not
            # usmStatsUnknownUserNames (#207).
            assert _unknown_engine_ids(agent) >= 1
