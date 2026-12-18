"""Debug output is often shared, so it must not hold passphrases and keys."""

import hashlib

import pytest

from pysnmp import debug
from pysnmp.entity import config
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
from pysnmp.proto.rfc1902 import OctetString
from pysnmp.proto.secmod.rfc3414 import localkey
from tests.agent_context import AGENT_PORT, AgentContextManager

AUTH_KEY = "auth-passphrase"
PRIV_KEY = "priv-passphrase"
# the user "usr-sha-aes" of the test agent
AGENT_AUTH_KEY = "authkey1"
AGENT_PRIV_KEY = "privkey1"


def _secrets(engine_ids):
    passphrases = [AUTH_KEY, PRIV_KEY, AGENT_AUTH_KEY, AGENT_PRIV_KEY]
    secrets = list(passphrases)
    for passphrase in passphrases:
        master = localkey.hash_passphrase(passphrase.encode(), hashlib.sha1)
        secrets.append(bytes(master).hex())
        for engine_id in engine_ids:
            localized = localkey.localize_key(
                master, OctetString(engine_id), hashlib.sha1
            )
            secrets.append(bytes(localized).hex())
    return secrets


@pytest.mark.asyncio
async def test_debug_output_has_no_passphrases_or_keys():
    lines = []
    debug.set_logger(debug.Debug("all", printer=lines.append))
    snmp_engine = SnmpEngine()
    try:
        # as an agent configures a user ...
        config.add_v3_user(
            snmp_engine,
            "local-user",
            config.USM_AUTH_HMAC96_SHA,
            AUTH_KEY,
            config.USM_PRIV_CFB128_AES,
            PRIV_KEY,
        )
        # ... and as a manager uses one with another engine
        async with AgentContextManager() as agent:
            error_indication, _, _, _ = await get_cmd(
                snmp_engine,
                UsmUserData(
                    "usr-sha-aes",
                    AGENT_AUTH_KEY,
                    AGENT_PRIV_KEY,
                    authProtocol=USM_AUTH_HMAC96_SHA,
                    privProtocol=USM_PRIV_CFB128_AES,
                ),
                await UdpTransportTarget.create(("127.0.0.1", AGENT_PORT)),
                ContextData(),
                ObjectType(ObjectIdentity("1.3.6.1.2.1.1.1.0")),
            )
            assert error_indication is None

            engine_ids = [
                each.get_mib_builder()
                .import_symbols("__SNMP-FRAMEWORK-MIB", "snmpEngineID")[0]
                .syntax.asOctets()
                for each in (snmp_engine, agent)
            ]
    finally:
        debug.set_logger(0)
        snmp_engine.close_dispatcher()

    output = "\n".join(str(line) for line in lines).lower()

    # the statements that used to print them are still there
    assert "addv3user" in output
    assert "cloned usm user entry" in output
    assert debug.HIDDEN in output

    for secret in _secrets(engine_ids):
        assert secret.lower() not in output
