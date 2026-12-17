"""Credentials of USM users must not be readable over SNMP, whatever the view."""

import asyncio

import pytest

from pysnmp.carrier.asyncio.dgram import udp
from pysnmp.entity import config, engine
from pysnmp.entity.rfc3413 import cmdrsp, context
from pysnmp.hlapi.v3arch.asyncio import (
    CommunityData,
    ContextData,
    ObjectIdentity,
    ObjectType,
    SnmpEngine,
    UdpTransportTarget,
    get_cmd,
    walk_cmd,
)

AUTH_KEY = "auth-passphrase"
PRIV_KEY = "priv-passphrase"


def _stored(builder, name):
    """Return the stored octets of a column instance, bypassing access control."""
    (entry,) = [
        symbol
        for symbol in builder.import_symbols(
            "PYSNMP-USM-MIB", "pysnmpUsmSecretEntry", "pysnmpUsmKeyEntry"
        )
        if symbol.name == name[: len(symbol.name)]
    ]
    return entry.getNode(name).syntax.asOctets()


def _discloses(value, secrets):
    return hasattr(value, "asOctets") and value.asOctets() in secrets


@pytest.mark.asyncio
async def test_credentials_are_not_readable():
    agent = engine.SnmpEngine()
    transport = udp.UdpTransport().open_server_mode(("127.0.0.1", 0))
    config.add_transport(agent, udp.DOMAIN_NAME, transport)
    config.add_v1_system(agent, "reader", "public")
    config.add_vacm_user(agent, 2, "reader", "noAuthNoPriv", (1,))
    config.add_v3_user(
        agent,
        "admin",
        config.USM_AUTH_HMAC96_SHA,
        AUTH_KEY,
        config.USM_PRIV_CFB128_AES,
        PRIV_KEY,
    )
    snmp_context = context.SnmpContext(agent)
    cmdrsp.GetCommandResponder(agent, snmp_context)
    cmdrsp.NextCommandResponder(agent, snmp_context)

    builder = agent.get_mib_builder()
    (user_entry,) = builder.import_symbols("SNMP-USER-BASED-SM-MIB", "usmUserEntry")
    (secret_entry, key_entry) = builder.import_symbols(
        "PYSNMP-USM-MIB", "pysnmpUsmSecretEntry", "pysnmpUsmKeyEntry"
    )
    user = user_entry.getInstIdFromIndices(agent.snmpEngineID, "admin")
    names = [
        secret_entry.name + (column,) + secret_entry.getInstIdFromIndices("admin")
        for column in (1, 2, 3)
    ] + [key_entry.name + (column,) + user for column in (1, 2, 3, 4)]
    secrets = [_stored(builder, name) for name in names]
    assert AUTH_KEY.encode() in secrets and PRIV_KEY.encode() in secrets
    # the user name is not a secret, but the rest is
    secrets.remove(b"admin")

    manager = SnmpEngine()
    try:
        await asyncio.sleep(0.1)
        target = await UdpTransportTarget.create(
            transport.transport.get_extra_info("sockname")
        )
        arguments = manager, CommunityData("public"), target, ContextData()

        for name in names:
            indication, _, _, var_binds = await get_cmd(
                *arguments, ObjectType(ObjectIdentity(name))
            )
            assert indication is None
            for _, value in var_binds:
                assert not _discloses(value, secrets)

        seen = 0
        async for indication, status, _, var_binds in walk_cmd(
            *arguments, ObjectType(ObjectIdentity((1, 3))), lookupMib=False
        ):
            assert indication is None and not status
            for _, value in var_binds:
                seen += 1
                assert not _discloses(value, secrets)
        assert seen > 50
    finally:
        manager.close_dispatcher()
        agent.close_dispatcher()
