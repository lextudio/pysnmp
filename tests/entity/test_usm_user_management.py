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
from pysnmp.proto import errind, error, rfc1902
from pysnmp.proto.secmod import rfc2786
from pysnmp.proto.secmod.rfc3414 import keychange, localkey
from pysnmp.smi.error import CommitFailedError, NoSuchInstanceError

USER_ENTRY = (1, 3, 6, 1, 6, 3, 15, 1, 2, 2, 1)
CLONE_FROM, AUTH_PROTOCOL, PRIV_PROTOCOL = 4, 5, 8
DH_OWN_PRIV_KEY_CHANGE = (1, 3, 6, 1, 3, 101, 1, 1, 2, 1, 4)
CREATE_AND_GO, CREATE_AND_WAIT = rfc1902.Integer32(4), rfc1902.Integer32(5)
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


@pytest.mark.asyncio
@pytest.mark.parametrize("status_first", [True, False])
async def test_user_created_from_a_template(agent, status_first):
    config.add_vacm_user(agent.engine, 3, "new", "authPriv", (1, 3), (1, 3))
    var_binds = [
        (agent.name(STATUS, "new"), CREATE_AND_GO),
        (agent.name(CLONE_FROM, "new"), rfc1902.ObjectIdentifier(agent.name(STATUS))),
    ]
    if not status_first:
        var_binds.reverse()
    assert await agent.set(user("boss"), *var_binds) is None

    # the new user has the keys of the template until they are changed
    template_keys = {"auth": "victim-auth", "priv": "victim-priv"}
    assert await agent.accepts(user("new", **template_keys))
    value = agent.key_change("victim-auth", "new-auth-key")
    name = agent.name(AUTH_KEY_CHANGE, "new")
    assert await agent.set(user("boss"), (name, value)) is None
    assert not await agent.accepts(user("new", **template_keys))
    assert await agent.accepts(user("new", "new-auth-key", "victim-priv"))
    assert await agent.accepts(user("victim"))

    # setting it again does nothing, and it does not tell the template
    assert await agent.set(user("boss"), var_binds[status_first]) is None
    assert await agent.accepts(user("new", "new-auth-key", "victim-priv"))
    _, (pointer,) = await agent.request(
        get_cmd, user("boss"), (agent.name(CLONE_FROM, "new"),)
    )
    assert tuple(pointer) == (0, 0)


@pytest.mark.asyncio
async def test_user_without_keys_can_not_be_active(agent):
    status = agent.name(STATUS, "new")
    boss = user("boss")
    assert await agent.set(boss, (status, CREATE_AND_GO)) == "inconsistentValue"
    _, (value,) = await agent.request(get_cmd, boss, (status,))
    assert value.prettyPrint() == "No Such Instance currently exists at this OID"

    assert await agent.set(boss, (status, CREATE_AND_WAIT)) is None
    assert await agent.set(boss, (status, ACTIVE)) == "inconsistentValue"
    _, (value,) = await agent.request(get_cmd, boss, (status,))
    assert value == 3  # notReady
    assert not await agent.accepts(user("new"))


@pytest.mark.asyncio
async def test_user_created_from_an_unusable_template(agent):
    status = agent.name(STATUS)
    assert await agent.set(user("boss"), (status, NOT_IN_SERVICE)) is None
    for template in (status, agent.name(STATUS, "nobody"), (0, 0)):
        error_status = await agent.set(
            user("boss"),
            (agent.name(STATUS, "new"), CREATE_AND_GO),
            (agent.name(CLONE_FROM, "new"), rfc1902.ObjectIdentifier(template)),
        )
        assert error_status == "inconsistentName"
    names = agent.name(STATUS, "new"), agent.name(AUTH_PROTOCOL, "new")
    _, values = await agent.request(get_cmd, user("boss"), *((n,) for n in names))
    assert all("No Such Instance" in value.prettyPrint() for value in values)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "protocol, size",
    [
        (config.USM_PRIV_CFB128_AES, 16),
        (config.USM_PRIV_CFB192_AES, 24),
        (config.USM_PRIV_CFB256_AES, 32),
        (config.USM_PRIV_CFB256_AES_BLUMENTHAL, 32),
    ],
)
async def test_dh_priv_key_change(agent, protocol, size):
    # users only get the columns of modules loaded before
    agent.engine.get_mib_builder().load_modules("SNMP-USM-DH-OBJECTS-MIB")
    config.add_v3_user(
        agent.engine,
        "victim",
        config.USM_AUTH_HMAC96_SHA,
        "victim-auth",
        protocol,
        "victim-priv",
    )
    victim = UsmUserData(
        "victim",
        "victim-auth",
        "victim-priv",
        authProtocol=config.USM_AUTH_HMAC96_SHA,
        privProtocol=protocol,
    )
    name = DH_OWN_PRIV_KEY_CHANGE + agent.name(STATUS)[len(USER_ENTRY) + 1 :]
    (key_entry,) = agent.engine.get_mib_builder().import_symbols(
        "PYSNMP-USM-MIB", "pysnmpUsmKeyEntry"
    )
    key = key_entry.name + (2,) + name[len(DH_OWN_PRIV_KEY_CHANGE) :]

    error_status, (public,) = await agent.request(get_cmd, victim, (name,))
    assert error_status is None
    params = rfc2786.get_default_parameters()
    private, own_public = rfc2786.generate_key_pair(params)
    value = bytes(public) + rfc2786.int_to_bytes(own_public, len(public))
    before = bytes(key_entry.getNode(key).syntax)
    shared = rfc2786.compute_shared_secret(params, private, bytes(public))
    new_key = rfc2786.derive_key(shared, size)

    # it is undone together with the rest of the request
    (contact,) = agent.engine.get_mib_builder().import_symbols(
        "__SNMPv2-MIB", "sysContact"
    )
    var_binds = [(name, rfc1902.OctetString(value))]
    broken = (contact.name, rfc1902.OctetString("x"))
    with mock.patch.object(contact, "writeCommit", side_effect=CommitFailedError()):
        for times in (1, 2):
            error_status = await agent.set(victim, *var_binds * times, broken)
            assert error_status == "commitFailed"
            assert bytes(key_entry.getNode(key).syntax) == before

    assert await agent.set(victim, *var_binds) is None
    assert bytes(key_entry.getNode(key).syntax) == new_key
    assert not await agent.accepts(victim)


def test_user_with_a_bad_passphrase_gets_no_row():
    snmp_engine = engine.SnmpEngine()
    with pytest.raises(error.ProtocolError):
        config.add_v3_user(snmp_engine, "user", config.USM_AUTH_HMAC96_SHA, "")
    (status,) = snmp_engine.get_mib_builder().import_symbols(
        "SNMP-USER-BASED-SM-MIB", "usmUserStatus"
    )
    with pytest.raises(NoSuchInstanceError):
        status.getNextNode(status.name)


def user_rows(snmp_engine):
    (status,) = snmp_engine.get_mib_builder().import_symbols(
        "SNMP-USER-BASED-SM-MIB", "usmUserStatus"
    )
    return [name for name, node in status._vars.items() if node.syntax == ACTIVE]


@pytest.mark.asyncio
async def test_deleting_a_user_deletes_its_rows_for_other_engines(agent):
    """Including those somebody has set usmUserCloneFrom of."""
    manager = SnmpEngine()
    config.add_v3_user(
        manager,
        "victim",
        config.USM_AUTH_HMAC96_SHA,
        "victim-auth",
        config.USM_PRIV_CFB128_AES,
        "victim-priv",
    )
    config.add_v3_user(manager, "other", config.USM_AUTH_HMAC96_SHA, "other-auth")
    others = len(user_rows(manager)) - 1
    target = await UdpTransportTarget.create(
        agent.transport.transport.get_extra_info("sockname"), timeout=1, retries=0
    )
    indication, *_ = await get_cmd(
        manager,
        user("victim"),
        target,
        ContextData(),
        ObjectType(ObjectIdentity(SYS_DESCR)),
        lookupMib=False,
    )
    assert indication is None
    assert len(user_rows(manager)) == others + 2

    derived = agent.name(CLONE_FROM)
    controller = manager.message_dispatcher.mib_instrum_controller
    over_snmp = {"snmpEngine": manager, "acFun": lambda *args, **kwargs: None}
    controller.write_variables((derived, (0, 0)), **over_snmp)
    ((_, value),) = controller.read_variables((derived, None), **over_snmp)
    assert tuple(value) == (0, 0)

    config.delete_v3_user(manager, "victim")
    assert len(user_rows(manager)) == others
    manager.close_dispatcher()


@pytest.mark.asyncio
async def test_key_changed_twice_in_a_failed_request(agent):
    (contact,) = agent.engine.get_mib_builder().import_symbols(
        "__SNMPv2-MIB", "sysContact"
    )
    name = agent.name(AUTH_KEY_CHANGE)
    changes = [
        (name, agent.key_change("victim-auth", new))
        for new in ("new-key-1", "new-key-2")
    ]
    broken = (contact.name, rfc1902.OctetString("x"))
    with mock.patch.object(contact, "writeCommit", side_effect=CommitFailedError()):
        assert await agent.set(user("boss"), *changes, broken) == "commitFailed"
    assert await agent.accepts(user("victim"))


@pytest.mark.asyncio
@pytest.mark.parametrize("clone_first", [True, False])
async def test_user_created_from_a_template_without_privacy(agent, clone_first):
    """The request may also say that the user does not need a protocol."""
    config.add_vacm_user(agent.engine, 3, "new", "authNoPriv", (1, 3), (1, 3))
    var_binds = [
        (agent.name(CLONE_FROM, "new"), rfc1902.ObjectIdentifier(agent.name(STATUS))),
        (
            agent.name(PRIV_PROTOCOL, "new"),
            rfc1902.ObjectIdentifier(config.USM_PRIV_NONE),
        ),
    ]
    if not clone_first:
        var_binds.reverse()
    var_binds.append((agent.name(STATUS, "new"), CREATE_AND_GO))
    assert await agent.set(user("boss"), *var_binds) is None
    name = agent.name(PRIV_PROTOCOL, "new")
    _, (protocol,) = await agent.request(get_cmd, user("boss"), (name,))
    assert tuple(protocol) == config.USM_PRIV_NONE
    auth_only = UsmUserData(
        "new", "victim-auth", authProtocol=config.USM_AUTH_HMAC96_SHA
    )
    assert await agent.accepts(auth_only)
    assert not await agent.accepts(user("new", "victim-auth", "victim-priv"))


def test_deleting_a_user_spares_unrelated_users():
    """Not all the users need to have a value of usmUserCloneFrom."""
    snmp_engine = engine.SnmpEngine()
    remote = rfc1902.OctetString(b"\xff" * 32)
    for engine_id in (None, remote):
        config.add_v3_user(snmp_engine, "victim", securityEngineId=engine_id)
    (entry, clone_from) = snmp_engine.get_mib_builder().import_symbols(
        "SNMP-USER-BASED-SM-MIB", "usmUserEntry", "usmUserCloneFrom"
    )
    local = entry.getInstIdFromIndices(snmp_engine.snmpEngineID, "victim")
    derived = entry.getInstIdFromIndices(remote, "victim")
    node = clone_from.getNode(clone_from.name + derived)
    node.syntax = node.syntax.clone(local)

    bare = []
    for name in ("aa", "zz"):
        index = entry.getInstIdFromIndices(snmp_engine.snmpEngineID, name)
        bare.append(entry.name + (STATUS,) + index)
        snmp_engine.message_dispatcher.mib_instrum_controller.write_variables(
            (bare[-1], CREATE_AND_WAIT),
            snmpEngine=snmp_engine,
            acFun=lambda *args, **kwargs: None,
        )

    config.delete_v3_user(snmp_engine, "victim")
    (status,) = snmp_engine.get_mib_builder().import_symbols(
        "SNMP-USER-BASED-SM-MIB", "usmUserStatus"
    )
    left = [name[len(status.name) :] for name in status._vars]
    assert local not in left and derived not in left
    assert all(name in status._vars for name in bare)


async def ask_remote(snmp_engine, agent, name, auth_key):
    """Send a request as a user that is known to the local engine only."""
    target = await UdpTransportTarget.create(
        agent.transport.transport.get_extra_info("sockname"), timeout=1, retries=0
    )
    indication, *_ = await get_cmd(
        snmp_engine,
        UsmUserData(name, **auth_key),
        target,
        ContextData(),
        ObjectType(ObjectIdentity(SYS_DESCR)),
        lookupMib=False,
    )
    return indication


@pytest.mark.asyncio
async def test_user_with_localized_keys_is_unknown_to_other_engines(agent):
    """There is nothing to compute a key for another engine from."""
    manager = SnmpEngine()
    key = {
        "authKey": rfc1902.OctetString(bytes(range(20))),
        "authProtocol": config.USM_AUTH_HMAC96_SHA,
        "authKeyType": config.USM_KEY_TYPE_LOCALIZED,
    }
    indication = await ask_remote(manager, agent, "victim", key)
    assert indication == errind.unknownSecurityName
    # nor is a row left for the next request
    with pytest.raises(error.StatusInformation) as exc:
        await ask_remote(manager, agent, "victim", key)
    assert exc.value["errorIndication"] == errind.unknownSecurityName
    manager.close_dispatcher()


def test_adding_a_user_again_drops_the_keys_for_other_engines():
    snmp_engine = engine.SnmpEngine()
    protocol, remote = config.USM_AUTH_HMAC96_SHA, rfc1902.OctetString(b"\xff" * 12)
    (key_entry,) = snmp_engine.get_mib_builder().import_symbols(
        "PYSNMP-USM-MIB", "pysnmpUsmKeyEntry"
    )
    usm = snmp_engine.security_models[3]
    for passphrase in ("first-key", "second-key"):
        config.add_v3_user(snmp_engine, "user", protocol, passphrase)
        assert len(user_rows(snmp_engine)) == 1
        usm._SnmpUSMSecurityModel__clone_user_info(snmp_engine, remote, "user")
        index = key_entry.getInstIdFromIndices(remote, "user")
        key = key_entry.getNode(key_entry.name + (1,) + index).syntax
        assert key == localkey.password_to_key(passphrase, remote, sha1)


@pytest.mark.asyncio
async def test_user_created_from_a_template_is_unknown_to_other_engines(agent):
    """It must not use the keys the template has there."""
    assert (
        await agent.set(
            user("boss"),
            (agent.name(STATUS, "new"), CREATE_AND_GO),
            (
                agent.name(CLONE_FROM, "new"),
                rfc1902.ObjectIdentifier(agent.name(STATUS)),
            ),
        )
        is None
    )
    usm = agent.engine.security_models[3]
    clone = usm._SnmpUSMSecurityModel__clone_user_info
    before = user_rows(agent.engine)
    with pytest.raises(NoSuchInstanceError):
        clone(agent.engine, rfc1902.OctetString(b"\xff" * 12), "new")
    assert user_rows(agent.engine) == before


@pytest.mark.asyncio
async def test_protocol_without_a_key_is_refused(agent):
    config.add_v3_user(agent.engine, "plain")
    boss = user("boss")
    sha = rfc1902.ObjectIdentifier(config.USM_AUTH_HMAC96_SHA)
    sha256 = rfc1902.ObjectIdentifier(config.USM_AUTH_HMAC192_SHA256)
    name = agent.name(AUTH_PROTOCOL, "plain")
    assert await agent.set(boss, (name, sha)) == "inconsistentValue"
    _, (protocol,) = await agent.request(get_cmd, boss, (name,))
    assert tuple(protocol) == config.USM_AUTH_NONE

    name = agent.name(AUTH_PROTOCOL)
    assert await agent.set(boss, (name, sha)) is None  # no change
    assert await agent.set(boss, (name, sha256)) == "inconsistentValue"
    assert await agent.accepts(user("victim"))

    for position in (0, 1, 2):
        var_binds = [
            (agent.name(STATUS, "new"), CREATE_AND_GO),
            (
                agent.name(CLONE_FROM, "new"),
                rfc1902.ObjectIdentifier(agent.name(STATUS)),
            ),
        ]
        var_binds.insert(position, (agent.name(AUTH_PROTOCOL, "new"), sha256))
        assert await agent.set(boss, *var_binds) == "inconsistentValue"
        _, (value,) = await agent.request(get_cmd, boss, (agent.name(STATUS, "new"),))
        assert "No Such Instance" in value.prettyPrint()


class TestRowsForOtherEngines:
    """They follow the user they have been made from."""

    REMOTE = rfc1902.OctetString(b"\xff" * 12)

    def lookup(self, agent, name="victim"):
        usm = agent.engine.security_models[3]
        controller = agent.engine.message_dispatcher.mib_instrum_controller
        try:
            info = usm._SnmpUSMSecurityModel__get_user_info(
                controller, self.REMOTE, rfc1902.OctetString(name)
            )
        except NoSuchInstanceError:
            return None
        return tuple(info[2]), bytes(info[3]), tuple(info[4])

    def clone(self, agent, name="victim"):
        usm = agent.engine.security_models[3]
        usm._SnmpUSMSecurityModel__clone_user_info(agent.engine, self.REMOTE, name)
        return self.lookup(agent, name)

    @pytest.mark.asyncio
    async def test_unchanged(self, agent):
        row = self.clone(agent)
        assert row == self.lookup(agent) == self.lookup(agent)
        name = agent.name(AUTH_KEY_CHANGE)
        value = agent.key_change("victim-auth", "new-auth-key")
        assert await agent.set(user("boss"), (name, value)) is None
        # the key for this engine has nothing to do with those for the others
        assert self.lookup(agent) == row

    @pytest.mark.asyncio
    async def test_changed_itself(self, agent):
        """As after changing the key of the user at the other engine."""
        protocols = self.clone(agent)[::2]
        (entry,) = agent.engine.get_mib_builder().import_symbols(
            "SNMP-USER-BASED-SM-MIB", "usmUserEntry"
        )
        index = entry.getInstIdFromIndices(self.REMOTE, "victim")
        name = USER_ENTRY + (AUTH_KEY_CHANGE,) + index
        old, new = (
            bytes(localkey.password_to_key(key, self.REMOTE, sha1))
            for key in ("victim-auth", "new-auth-key")
        )
        mask = sha1(old + RANDOM[:20]).digest()
        delta = bytes(a ^ b for a, b in zip(mask, new))
        value = rfc1902.OctetString(RANDOM[:20] + delta)
        assert await agent.set(user("boss"), (name, value)) is None
        for _ in range(2):
            assert self.lookup(agent) == (protocols[0], new, protocols[1])

        no_privacy = rfc1902.ObjectIdentifier(config.USM_PRIV_NONE)
        name = USER_ENTRY + (PRIV_PROTOCOL,) + index
        assert await agent.set(user("boss"), (name, no_privacy)) is None
        assert self.lookup(agent) == (protocols[0], new, config.USM_PRIV_NONE)

        # the user of this engine still decides
        status = (agent.name(STATUS), NOT_IN_SERVICE)
        assert await agent.set(user("boss"), status) is None
        assert self.lookup(agent) is None

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "column, value",
        [
            (STATUS, NOT_IN_SERVICE),
            (STATUS, rfc1902.Integer32(6)),
            (PRIV_PROTOCOL, rfc1902.ObjectIdentifier(config.USM_PRIV_NONE)),
        ],
    )
    async def test_changed_over_snmp(self, agent, column, value):
        assert self.clone(agent)
        rows = len(user_rows(agent.engine))
        assert await agent.set(user("boss"), (agent.name(column), value)) is None
        assert self.lookup(agent) is None
        assert len(user_rows(agent.engine)) < rows  # it is gone for good
        assert self.lookup(agent) is None

    @pytest.mark.asyncio
    async def test_replaced_over_snmp(self, agent):
        assert self.clone(agent)
        boss = user("boss")
        status = agent.name(STATUS)
        assert await agent.set(boss, (status, rfc1902.Integer32(6))) is None
        template = rfc1902.ObjectIdentifier(agent.name(STATUS, "boss"))
        var_binds = (status, CREATE_AND_GO), (agent.name(CLONE_FROM), template)
        assert await agent.set(boss, *var_binds) is None
        assert await agent.accepts(user("victim", "boss-auth", "boss-priv"))
        assert self.lookup(agent) is None

    def test_replaced_by_the_application(self):
        class Agent:
            engine = engine.SnmpEngine()

        protocol = config.USM_AUTH_HMAC96_SHA
        config.add_v3_user(Agent.engine, "victim", protocol, "first-key")
        row = self.clone(Agent)
        # as an application may do without the functions of config
        (key_entry,) = Agent.engine.get_mib_builder().import_symbols(
            "PYSNMP-USM-MIB", "pysnmpUsmKeyEntry"
        )
        index = key_entry.getInstIdFromIndices(Agent.engine.snmpEngineID, "victim")
        node = key_entry.getNode(key_entry.name + (3,) + index)
        node.syntax = node.syntax.clone(localkey.hash_passphrase("second-key", sha1))
        assert self.lookup(Agent) is None
        assert self.clone(Agent) not in (None, row)


def test_request_that_names_the_user_row_itself():
    from pysnmp.smi.error import MibOperationError

    snmp_engine = engine.SnmpEngine()
    config.add_v3_user(snmp_engine, "victim")
    (entry,) = snmp_engine.get_mib_builder().import_symbols(
        "SNMP-USER-BASED-SM-MIB", "usmUserEntry"
    )
    controller = snmp_engine.message_dispatcher.mib_instrum_controller
    over_snmp = {"snmpEngine": snmp_engine, "acFun": lambda *args, **kwargs: None}

    # the var-bind that is in order is cleaned up, whatever the other is
    with pytest.raises(MibOperationError):
        controller.write_variables(
            (
                (1, 3, 6, 1, 2, 1, 1, 4, 0),
                rfc1902.OctetString(b"x"),
            ),
            (entry.name, rfc1902.Integer32(1)),
            **over_snmp,
        )
    snmp_engine.close_dispatcher()
