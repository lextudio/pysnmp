"""Managing USM users over SNMP: what a SET reports must have taken effect."""

import asyncio
from hashlib import md5, sha1
from unittest import mock

import pytest
import pytest_asyncio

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
    UsmUserData,
    get_cmd,
    set_cmd,
)
from pysnmp.proto import errind, rfc1902
from pysnmp.proto.secmod.rfc3414 import keychange, localkey

USER_ENTRY = (1, 3, 6, 1, 6, 3, 15, 1, 2, 2, 1)
AUTH_KEY_CHANGE, OWN_AUTH_KEY_CHANGE = 6, 7
PRIV_KEY_CHANGE, OWN_PRIV_KEY_CHANGE, STATUS = 9, 10, 13
SYS_DESCR = (1, 3, 6, 1, 2, 1, 1, 1, 0)
NOT_IN_SERVICE, ACTIVE = rfc1902.Integer32(2), rfc1902.Integer32(1)
RANDOM = bytes(range(20))


@pytest.mark.parametrize(
    "hash_func, old, new, delta",
    [
        # RFC 3414 A.5.1 and A.5.2
        (
            md5,
            "maplesyrup",
            "87021d7bd9d101ba05ea6e3bf9d9bd4a",
            "8805615141676cc9196174e742a32551",
        ),
        (
            sha1,
            "maplesyrup",
            "78e2dcce79d59403b58c1bbaa5bff46391f1cd25",
            "9c1017f4fd483d2de8d5fadbf84392cb06457051",
        ),
    ],
)
def test_key_change_samples(hash_func, old, new, delta):
    engine_id = rfc1902.OctetString(hexValue="000000000000000000000002")
    old_key = bytes(localkey.password_to_key(old, engine_id, hash_func))
    value = bytes(len(old_key)) + bytes.fromhex(delta)
    assert keychange.apply_key_change(hash_func, old_key, value).hex() == new


def test_key_change_of_a_key_longer_than_the_digest():
    """AES-256 keys of an MD5 user take two rounds of the hash."""
    old, random, new = bytes(range(32)), bytes(32), bytes(range(100, 132))
    first = md5(old + random).digest()
    mask = first + md5(first + random).digest()
    delta = bytes(a ^ b for a, b in zip(mask, new))
    assert keychange.apply_key_change(md5, old, random + delta) == new


@pytest.mark.parametrize("size", [0, 16, 39, 41, 80])
def test_key_change_of_wrong_length(size):
    with pytest.raises(ValueError):
        keychange.apply_key_change(sha1, bytes(20), bytes(size))


class Agent:
    def __init__(self):
        self.engine = engine.SnmpEngine()
        self.transport = udp.UdpTransport().open_server_mode(("127.0.0.1", 0))
        config.add_transport(self.engine, udp.DOMAIN_NAME, self.transport)
        for name in ("boss", "victim"):
            config.add_v3_user(
                self.engine,
                name,
                config.USM_AUTH_HMAC96_SHA,
                name + "-auth",
                config.USM_PRIV_CFB128_AES,
                name + "-priv",
            )
            config.add_vacm_user(self.engine, 3, name, "authPriv", (1, 3), (1, 3))
        # a community with the security name of a user
        config.add_v1_system(self.engine, "area", "public", securityName="victim")
        config.add_vacm_user(self.engine, 2, "victim", "noAuthNoPriv", (1, 3), (1, 3))
        snmp_context = context.SnmpContext(self.engine)
        cmdrsp.GetCommandResponder(self.engine, snmp_context)
        cmdrsp.SetCommandResponder(self.engine, snmp_context)

    def name(self, column, user="victim"):
        (entry,) = self.engine.get_mib_builder().import_symbols(
            "SNMP-USER-BASED-SM-MIB", "usmUserEntry"
        )
        index = entry.getInstIdFromIndices(self.engine.snmpEngineID, user)
        return USER_ENTRY + (column,) + index

    async def request(self, command, auth, *var_binds):
        """Return the error, if any, and the values from a new manager."""
        manager = SnmpEngine()
        try:
            target = await UdpTransportTarget.create(
                self.transport.transport.get_extra_info("sockname"),
                timeout=1,
                retries=0,
            )
            indication, status, _, result = await command(
                manager,
                auth,
                target,
                ContextData(),
                *(ObjectType(ObjectIdentity(n), *v) for n, *v in var_binds),
                lookupMib=False,
            )
        finally:
            manager.close_dispatcher()
        error = str(indication) if indication else status and status.prettyPrint()
        return error or None, [value for _, value in result]

    async def set(self, auth, *var_binds):
        return (await self.request(set_cmd, auth, *var_binds))[0]

    async def accepts(self, auth):
        error, _ = await self.request(get_cmd, auth, (SYS_DESCR,))
        return error is None

    def key_change(self, old, new, size=20):
        """Return the value that changes one passphrase into another."""
        old, new = (
            bytes(localkey.password_to_key(key, self.engine.snmpEngineID, sha1))[:size]
            for key in (old, new)
        )
        random = RANDOM[:size]
        mask = sha1(old + random).digest()
        return rfc1902.OctetString(random + bytes(a ^ b for a, b in zip(mask, new)))


def user(name, auth=None, priv=None):
    return UsmUserData(
        name,
        auth or name + "-auth",
        priv or name + "-priv",
        authProtocol=config.USM_AUTH_HMAC96_SHA,
        privProtocol=config.USM_PRIV_CFB128_AES,
    )


@pytest_asyncio.fixture
async def agent():
    agent = Agent()
    await asyncio.sleep(0.1)
    yield agent
    agent.engine.close_dispatcher()


@pytest.mark.asyncio
async def test_user_out_of_service_is_refused(agent):
    # a user for any engine does not stand in for the one out of service
    config.add_v3_user(
        agent.engine,
        "victim",
        config.USM_AUTH_HMAC96_SHA,
        "victim-auth",
        config.USM_PRIV_CFB128_AES,
        "victim-priv",
        securityEngineId=rfc1902.OctetString(hexValue="0000000000"),
    )
    assert await agent.accepts(user("victim"))
    assert await agent.set(user("boss"), (agent.name(STATUS), NOT_IN_SERVICE)) is None
    assert not await agent.accepts(user("victim"))
    assert await agent.accepts(user("boss"))

    assert await agent.set(user("boss"), (agent.name(STATUS), ACTIVE)) is None
    assert await agent.accepts(user("victim"))


@pytest.mark.asyncio
async def test_user_out_of_service_can_not_send(agent):
    """A manager does not make a row for a new peer from a user out of service."""
    manager = SnmpEngine()
    try:
        target = await UdpTransportTarget.create(
            agent.transport.transport.get_extra_info("sockname"), timeout=1, retries=0
        )
        arguments = user("victim"), target, ContextData()
        object_type = ObjectType(ObjectIdentity(SYS_DESCR))
        # registers the user, but the peer is yet to be discovered
        config.add_v3_user(
            manager,
            "victim",
            config.USM_AUTH_HMAC96_SHA,
            "victim-auth",
            config.USM_PRIV_CFB128_AES,
            "victim-priv",
        )
        (entry,) = manager.get_mib_builder().import_symbols(
            "SNMP-USER-BASED-SM-MIB", "usmUserEntry"
        )
        index = entry.getInstIdFromIndices(manager.snmpEngineID, "victim")
        status = entry.getNode(entry.name + (STATUS,) + index)
        with mock.patch.object(config, "add_v3_user"):
            status.syntax = status.syntax.clone(2)
            indication, *_ = await get_cmd(manager, *arguments, object_type)
            assert str(indication) == str(errind.unknownSecurityName)

            status.syntax = status.syntax.clone(1)
            indication, *_ = await get_cmd(manager, *arguments, object_type)
            assert indication is None
    finally:
        manager.close_dispatcher()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "column, requester", [(AUTH_KEY_CHANGE, "boss"), (OWN_AUTH_KEY_CHANGE, "victim")]
)
async def test_auth_key_change(agent, column, requester):
    value = agent.key_change("victim-auth", "new-auth-key")
    assert await agent.set(user(requester), (agent.name(column), value)) is None
    assert not await agent.accepts(user("victim"))
    assert await agent.accepts(user("victim", auth="new-auth-key"))

    error, (stored,) = await agent.request(get_cmd, user("boss"), (agent.name(column),))
    assert error is None and bytes(stored) == b""


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "column, requester", [(PRIV_KEY_CHANGE, "boss"), (OWN_PRIV_KEY_CHANGE, "victim")]
)
async def test_priv_key_change(agent, column, requester):
    value = agent.key_change("victim-priv", "new-priv-key", 16)
    assert await agent.set(user(requester), (agent.name(column), value)) is None
    assert not await agent.accepts(user("victim"))
    assert await agent.accepts(user("victim", priv="new-priv-key"))


@pytest.mark.asyncio
async def test_own_key_change_by_others_is_refused(agent):
    value = agent.key_change("victim-auth", "new-auth-key")
    for auth in (user("boss"), CommunityData("public")):
        error = await agent.set(auth, (agent.name(OWN_AUTH_KEY_CHANGE), value))
        assert error == "noAccess"
    assert await agent.accepts(user("victim"))


@pytest.mark.asyncio
async def test_failed_key_changes_leave_the_key_alone(agent):
    value = agent.key_change("victim-auth", "new-auth-key")
    name = agent.name(AUTH_KEY_CHANGE)

    short = rfc1902.OctetString(bytes(value)[:-1])
    assert await agent.set(user("boss"), (name, short)) == "wrongLength"

    missing = agent.name(AUTH_KEY_CHANGE, user="nobody")
    assert await agent.set(user("boss"), (missing, value)) == "inconsistentName"

    # another variable of the same request is refused
    bad = agent.name(STATUS), rfc1902.Integer32(77)
    assert await agent.set(user("boss"), (name, value), bad) is not None
    assert await agent.accepts(user("victim"))


@pytest.mark.asyncio
async def test_key_change_is_undone(agent):
    """The key comes back if the rest of the request can not be committed."""
    builder = agent.engine.get_mib_builder()
    (column,) = builder.import_symbols("SNMP-USER-BASED-SM-MIB", "usmUserAuthKeyChange")
    (key_entry,) = builder.import_symbols("PYSNMP-USM-MIB", "pysnmpUsmKeyEntry")
    name = agent.name(AUTH_KEY_CHANGE)
    key = key_entry.name + (1,) + name[len(column.name) :]
    before = bytes(key_entry.getNode(key).syntax)
    var_bind = name, agent.key_change("victim-auth", "new-auth-key")

    column.writeTest(var_bind, snmpEngine=agent.engine)
    column.writeCommit(var_bind, snmpEngine=agent.engine)
    assert bytes(key_entry.getNode(key).syntax) != before
    column.writeUndo(var_bind, snmpEngine=agent.engine)
    assert bytes(key_entry.getNode(key).syntax) == before
