"""
Regression tests for VACM configuration and access control.

Covers:
  - etingof/pysnmp#206: VACM wildcard mask caused AttributeError on asNumbers()
    (vacmViewTreeFamilyMask was read as Integer32 instead of OctetString)
  - etingof/pysnmp#149: VACM context table leaked entries when users were deleted
"""

import asyncio
import pytest

from pysnmp.carrier.asyncio.dgram import udp
from pysnmp.entity import config, engine
from pysnmp.entity.rfc3413 import cmdrsp, context as rfc3413_context
from pysnmp.proto import rfc1902
from pysnmp.hlapi.v3arch.asyncio import (
    CommunityData,
    ContextData,
    ObjectIdentity,
    ObjectType,
    SnmpEngine,
    UdpTransportTarget,
    get_cmd,
    next_cmd,
)

VACM_TEST_PORT = 19162


async def _make_agent(port: int, mask: bytes) -> engine.SnmpEngine:
    """Start a minimal SNMPv2c agent with a VACM view using the given mask."""
    snmpEngine = engine.SnmpEngine()
    config.add_transport(
        snmpEngine,
        udp.DOMAIN_NAME,
        udp.UdpTransport().open_server_mode(("localhost", port)),
    )
    config.add_v1_system(snmpEngine, "public", "public")
    config.add_context(snmpEngine, b"")
    config.add_vacm_group(snmpEngine, "testgroup", 2, "public")
    config.add_vacm_access(
        snmpEngine, "testgroup", b"", 2, 1, "exact", "testView", "", ""
    )
    # Use caller-supplied mask so tests can exercise both empty and wildcard paths
    config.add_vacm_view(snmpEngine, "testView", "included", (1, 3, 6, 1, 2, 1), mask)
    snmpContext = rfc3413_context.SnmpContext(snmpEngine)
    cmdrsp.GetCommandResponder(snmpEngine, snmpContext)
    cmdrsp.NextCommandResponder(snmpEngine, snmpContext)
    snmpEngine.transport_dispatcher.job_started(1)
    snmpEngine.open_dispatcher()
    await asyncio.sleep(0.3)
    return snmpEngine


def _stop_agent(snmpEngine: engine.SnmpEngine) -> None:
    snmpEngine.transport_dispatcher.job_finished(1)
    snmpEngine.close_dispatcher()


# ---------------------------------------------------------------------------
# #206 — VACM wildcard mask must not raise AttributeError on asNumbers()
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_vacm_wildcard_mask_get():
    """
    Regression: etingof/pysnmp#206

    A VACM view configured with a non-trivial bitmask (not all-ones) caused
    rfc3415.py to call asNumbers() on an Integer32 instead of OctetString,
    raising AttributeError.  Verify that a GET succeeds when a wildcard mask
    is in use.
    """
    # 0xfe = 11111110 — wildcards the last bit of the first sub-identifier
    snmpEngine = await _make_agent(VACM_TEST_PORT, b"\xfe\xff\xff")
    try:
        with SnmpEngine() as mgr:
            ei, es, _, vbs = await get_cmd(
                mgr,
                CommunityData("public"),
                await UdpTransportTarget.create(
                    ("localhost", VACM_TEST_PORT), timeout=1, retries=0
                ),
                ContextData(),
                ObjectType(ObjectIdentity("SNMPv2-MIB", "sysDescr", 0)),
            )
        assert ei is None, f"Unexpected errorIndication: {ei}"
        assert int(es) == 0, f"Unexpected errorStatus: {es.prettyPrint()}"
        assert len(vbs) == 1
        assert "sysDescr" in vbs[0][0].prettyPrint()
    finally:
        _stop_agent(snmpEngine)


@pytest.mark.asyncio
async def test_vacm_empty_mask_get():
    """
    Complement to the wildcard test: an empty mask (all-ones, exact match)
    must also work correctly.
    """
    snmpEngine = await _make_agent(VACM_TEST_PORT + 1, b"")
    try:
        with SnmpEngine() as mgr:
            ei, es, _, vbs = await get_cmd(
                mgr,
                CommunityData("public"),
                await UdpTransportTarget.create(
                    ("localhost", VACM_TEST_PORT + 1), timeout=1, retries=0
                ),
                ContextData(),
                ObjectType(ObjectIdentity("SNMPv2-MIB", "sysDescr", 0)),
            )
        assert ei is None, f"Unexpected errorIndication: {ei}"
        assert int(es) == 0
        assert len(vbs) == 1
    finally:
        _stop_agent(snmpEngine)


# ---------------------------------------------------------------------------
# #149 — VACM context table must not leak entries after delete_vacm_user()
# ---------------------------------------------------------------------------


def _count_vacm_contexts(snmpEngine: engine.SnmpEngine) -> int:
    mibBuilder = snmpEngine.get_mib_builder()
    (vacmContextName,) = mibBuilder.import_symbols(
        "SNMP-VIEW-BASED-ACM-MIB", "vacmContextName"
    )
    count = 0
    node = vacmContextName
    while True:
        try:
            node = vacmContextName.getNextNode(node.name)
            count += 1
        except Exception:
            break
    return count


def test_vacm_context_table_no_leak_after_delete():
    """
    Regression: etingof/pysnmp#149

    Adding then deleting VACM users with named contexts must not leave orphaned
    rows in the vacmContextTable.
    """
    snmpEngine = engine.SnmpEngine()

    assert _count_vacm_contexts(snmpEngine) == 0

    contexts = [f"ctx{i}".encode() for i in range(5)]
    for i, ctx in enumerate(contexts):
        config.add_vacm_user(
            snmpEngine, 2, f"user{i}", "noAuthNoPriv", (1, 3, 6), contextName=ctx
        )

    assert _count_vacm_contexts(snmpEngine) == len(contexts)

    for i, ctx in enumerate(contexts):
        config.delete_vacm_user(
            snmpEngine, 2, f"user{i}", "noAuthNoPriv", (1, 3, 6), contextName=ctx
        )

    assert _count_vacm_contexts(snmpEngine) == 0


def test_vacm_context_table_no_leak_repeated_add_delete():
    """
    Repeated add/delete cycles for the same context name must not accumulate
    entries in the vacmContextTable.
    """
    snmpEngine = engine.SnmpEngine()

    for _ in range(10):
        config.add_vacm_user(
            snmpEngine, 2, "cycleuser", "noAuthNoPriv", (1, 3, 6), contextName=b"ctx0"
        )
        config.delete_vacm_user(
            snmpEngine, 2, "cycleuser", "noAuthNoPriv", (1, 3, 6), contextName=b"ctx0"
        )

    assert _count_vacm_contexts(snmpEngine) == 0


# ---------------------------------------------------------------------------
# A missing view must deny access (RFC 3415 section 3.2.5)
# ---------------------------------------------------------------------------


def _make_read_only_engine() -> engine.SnmpEngine:
    snmpEngine = engine.SnmpEngine()
    config.add_v1_system(snmpEngine, "ro", "ro")
    config.add_vacm_user(
        snmpEngine, 2, "ro", "noAuthNoPriv", readSubTree=(1, 3, 6, 1, 2, 1)
    )
    rfc3413_context.SnmpContext(snmpEngine)
    return snmpEngine


def test_read_only_user_write_view_is_denied():
    """add_vacm_user() without writeSubTree must not allow writes."""
    from pysnmp.proto import errind, error

    snmpEngine = _make_read_only_engine()
    acm = snmpEngine.access_control_model[3]
    name = (1, 3, 6, 1, 2, 1, 1, 4, 0)

    # The command responder passes pyasn1 objects, not plain Python values.
    security_name = rfc1902.OctetString("ro")
    context_name = rfc1902.OctetString(b"")

    acm.is_access_allowed(snmpEngine, 2, security_name, 1, "read", context_name, name)

    with pytest.raises(error.StatusInformation) as exc:
        acm.is_access_allowed(
            snmpEngine, 2, security_name, 1, "write", context_name, name
        )
    assert exc.value["errorIndication"] == errind.notInView


def test_verify_access_treats_returned_error_as_denial():
    """A returned StatusInformation must be treated as a denial."""
    from unittest import mock

    from pysnmp.proto import errind, error

    snmpEngine = _make_read_only_engine()
    returned = error.StatusInformation(errorIndication=errind.notInView)
    exec_ctx = {
        "securityModel": 2,
        "securityName": "ro",
        "securityLevel": 1,
        "contextName": b"",
        "pdu": mock.Mock(**{"getTagSet.return_value": None}),
    }

    with (
        mock.patch.object(
            snmpEngine.observer, "get_execution_context", return_value=exec_ctx
        ),
        mock.patch.object(
            type(snmpEngine.access_control_model[3]),
            "is_access_allowed",
            return_value=returned,
        ),
    ):
        denied = cmdrsp.CommandResponderBase.verify_access(
            "write",
            ((1, 3, 6, 1, 2, 1, 1, 4, 0), None),
            snmpEngine=snmpEngine,
        )

    assert denied is True


# ---------------------------------------------------------------------------
# Access row selection follows RFC 3415 section 3.2.5 / vacmAccessTable
# ---------------------------------------------------------------------------

_SYS_CONTACT = (1, 3, 6, 1, 2, 1, 1, 4, 0)


def _check(snmpEngine, model, level, view_type="read", name="sec"):
    acm = snmpEngine.access_control_model[3]
    acm.is_access_allowed(
        snmpEngine,
        model,
        rfc1902.OctetString(name),
        level,
        view_type,
        rfc1902.OctetString(b""),
        _SYS_CONTACT,
    )


def _engine_with_access_rows(rows, models=(2, 3)):
    """One group for *models*, one access row per (model, level) in *rows*."""
    snmpEngine = engine.SnmpEngine()
    config.add_context(snmpEngine, b"")
    for model in models:
        config.add_vacm_group(snmpEngine, "g", model, "sec")
    for model, level, view, *subtree in rows:
        config.add_vacm_access(
            snmpEngine, "g", b"", model, level, "exact", view, "", ""
        )
        config.add_vacm_view(
            snmpEngine,
            view,
            "included",
            subtree[0] if subtree else (1, 3, 6, 1, 2, 1),
            b"",
        )
    rfc3413_context.SnmpContext(snmpEngine)
    return snmpEngine


def test_lower_level_request_does_not_use_higher_level_row():
    from pysnmp.proto import error

    snmpEngine = _engine_with_access_rows([(3, 3, "v-priv")])
    _check(snmpEngine, 3, 3)
    with pytest.raises(error.StatusInformation):
        _check(snmpEngine, 3, 2)
    with pytest.raises(error.StatusInformation):
        _check(snmpEngine, 3, 1)


def test_higher_level_request_may_use_lower_level_row():
    snmpEngine = _engine_with_access_rows([(3, 1, "v-noauth")])
    _check(snmpEngine, 3, 2)
    _check(snmpEngine, 3, 3)


def test_other_security_model_does_not_use_row():
    from pysnmp.proto import error

    snmpEngine = _engine_with_access_rows([(3, 3, "v-usm")])
    for model in (1, 2):
        with pytest.raises(error.StatusInformation):
            _check(snmpEngine, model, 3)


def test_any_security_model_row_matches_every_model():
    snmpEngine = _engine_with_access_rows([(0, 1, "v-any")], models=(1, 2, 3))
    for model in (1, 2, 3):
        _check(snmpEngine, model, 1)


def test_specific_model_row_preferred_over_any():
    from pysnmp.proto import error

    # the 'any' row grants sysContact, the model-2 row does not
    snmpEngine = _engine_with_access_rows(
        [(0, 1, "v-any"), (2, 1, "v-v2c", (1, 3, 6, 1, 4))], models=(2, 3)
    )
    _check(snmpEngine, 3, 1)
    with pytest.raises(error.StatusInformation):
        _check(snmpEngine, 2, 1)


def _set_not_in_service(snmpEngine, symbol, entry_name, cook_args, column):
    """Mimic a committed RowStatus write: new value and a bumped branch id."""
    mb = snmpEngine.get_mib_builder()
    (entry,) = mb.import_symbols("SNMP-VIEW-BASED-ACM-MIB", entry_name)
    (status,) = mb.import_symbols("SNMP-VIEW-BASED-ACM-MIB", symbol)
    idx = entry.getInstIdFromIndices(*cook_args)
    node = status.getNode(status.name + idx)
    node.syntax = node.syntax.clone(2)  # notInService
    status.branchVersionId += 1


def test_inactive_security_to_group_row_is_ignored():
    from pysnmp.proto import error

    snmpEngine = _engine_with_access_rows([(3, 1, "v-noauth")], models=(3,))
    _check(snmpEngine, 3, 1)

    _set_not_in_service(
        snmpEngine,
        "vacmSecurityToGroupStatus",
        "vacmSecurityToGroupEntry",
        (3, "sec"),
        5,
    )
    with pytest.raises(error.StatusInformation):
        _check(snmpEngine, 3, 1)


def test_inactive_view_tree_family_row_is_ignored():
    from pysnmp.proto import error

    snmpEngine = _engine_with_access_rows([(3, 1, "v-noauth")], models=(3,))
    _check(snmpEngine, 3, 1)

    _set_not_in_service(
        snmpEngine,
        "vacmViewTreeFamilyStatus",
        "vacmViewTreeFamilyEntry",
        ("v-noauth", (1, 3, 6, 1, 2, 1)),
        6,
    )
    with pytest.raises(error.StatusInformation):
        _check(snmpEngine, 3, 1)


def test_inactive_community_row_does_not_authenticate():
    from pysnmp.proto import error
    from pysnmp.proto.secmod.rfc2576 import SnmpV2cSecurityModel

    snmpEngine = engine.SnmpEngine()
    config.add_v1_system(snmpEngine, "idx", "public")
    model = SnmpV2cSecurityModel()
    community = rfc1902.OctetString("public")

    assert model._com2sec(snmpEngine, community, ("127.0.0.1", 1))

    mb = snmpEngine.get_mib_builder()
    (entry,) = mb.import_symbols("SNMP-COMMUNITY-MIB", "snmpCommunityEntry")
    (status,) = mb.import_symbols("SNMP-COMMUNITY-MIB", "snmpCommunityStatus")
    idx = entry.getInstIdFromIndices("idx")
    node = status.getNode(status.name + idx)
    node.syntax = node.syntax.clone(2)  # notInService
    status.branchVersionId += 1

    with pytest.raises(error.StatusInformation):
        model._com2sec(snmpEngine, community, ("127.0.0.1", 1))
