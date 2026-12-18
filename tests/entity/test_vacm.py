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
from pysnmp.proto import errind, error, rfc1902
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


def _set_not_in_service(snmpEngine, mib, status_name, entry_name, indices):
    """Take a row out of service with a real RowStatus write."""
    mb = snmpEngine.get_mib_builder()
    (entry,) = mb.import_symbols(mib, entry_name)
    (status,) = mb.import_symbols(mib, status_name)
    snmpEngine.message_dispatcher.mib_instrum_controller.write_variables(
        (status.name + entry.getInstIdFromIndices(*indices), 2),  # notInService
        snmpEngine=snmpEngine,
    )
    assert (
        int(status.getNode(status.name + entry.getInstIdFromIndices(*indices)).syntax)
        == 2
    )


def test_inactive_security_to_group_row_is_ignored():
    from pysnmp.proto import error

    snmpEngine = _engine_with_access_rows([(3, 1, "v-noauth")], models=(3,))
    _check(snmpEngine, 3, 1)

    _set_not_in_service(
        snmpEngine,
        "SNMP-VIEW-BASED-ACM-MIB",
        "vacmSecurityToGroupStatus",
        "vacmSecurityToGroupEntry",
        (3, "sec"),
    )
    with pytest.raises(error.StatusInformation):
        _check(snmpEngine, 3, 1)


def test_inactive_view_tree_family_row_is_ignored():
    from pysnmp.proto import error

    snmpEngine = _engine_with_access_rows([(3, 1, "v-noauth")], models=(3,))
    _check(snmpEngine, 3, 1)

    _set_not_in_service(
        snmpEngine,
        "SNMP-VIEW-BASED-ACM-MIB",
        "vacmViewTreeFamilyStatus",
        "vacmViewTreeFamilyEntry",
        ("v-noauth", (1, 3, 6, 1, 2, 1)),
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

    _set_not_in_service(
        snmpEngine,
        "SNMP-COMMUNITY-MIB",
        "snmpCommunityStatus",
        "snmpCommunityEntry",
        ("idx",),
    )

    with pytest.raises(error.StatusInformation):
        model._com2sec(snmpEngine, community, ("127.0.0.1", 1))


def _write(snmpEngine, mib, column_name, entry_name, indices, value):
    """Write one column of a row, as a SET request does."""
    mb = snmpEngine.get_mib_builder()
    entry, column = mb.import_symbols(mib, entry_name, column_name)
    snmpEngine.message_dispatcher.mib_instrum_controller.write_variables(
        (column.name + entry.getInstIdFromIndices(*indices), value),
        snmpEngine=snmpEngine,
    )


def test_changed_access_row_applies_at_once():
    from pysnmp.proto import error

    snmpEngine = _engine_with_access_rows([(3, 1, "v-noauth")], models=(3,))
    _check(snmpEngine, 3, 1)

    _write(
        snmpEngine,
        "SNMP-VIEW-BASED-ACM-MIB",
        "vacmAccessReadViewName",
        "vacmAccessEntry",
        ("g", b"", 3, 1),
        b"",
    )
    with pytest.raises(error.StatusInformation):
        _check(snmpEngine, 3, 1)


def test_changed_view_row_applies_at_once():
    from pysnmp.proto import error

    snmpEngine = _engine_with_access_rows([(3, 1, "v-noauth")], models=(3,))
    _check(snmpEngine, 3, 1)

    _write(
        snmpEngine,
        "SNMP-VIEW-BASED-ACM-MIB",
        "vacmViewTreeFamilyType",
        "vacmViewTreeFamilyEntry",
        ("v-noauth", (1, 3, 6, 1, 2, 1)),
        2,  # excluded
    )
    with pytest.raises(error.StatusInformation):
        _check(snmpEngine, 3, 1)


def test_changed_community_row_applies_at_once():
    from pysnmp.proto.secmod.rfc2576 import SnmpV2cSecurityModel

    snmpEngine = engine.SnmpEngine()
    config.add_v1_system(snmpEngine, "idx", "public")
    model = SnmpV2cSecurityModel()
    community = rfc1902.OctetString("public")

    assert model._com2sec(snmpEngine, community, ("127.0.0.1", 1))[0] == b"idx"

    _write(
        snmpEngine,
        "SNMP-COMMUNITY-MIB",
        "snmpCommunitySecurityName",
        "snmpCommunityEntry",
        ("idx",),
        b"other",
    )
    assert model._com2sec(snmpEngine, community, ("127.0.0.1", 1))[0] == b"other"


@pytest.mark.parametrize(
    "column_name, entry_name, indices, value",
    [
        ("vacmGroupName", "vacmSecurityToGroupEntry", (3, "new"), b"g"),
        ("vacmAccessReadViewName", "vacmAccessEntry", ("new", b"", 3, 1), b"v"),
        (
            "vacmViewTreeFamilyType",
            "vacmViewTreeFamilyEntry",
            ("new", (1, 3, 6)),
            1,
        ),
    ],
)
def test_row_without_a_status_is_ignored(column_name, entry_name, indices, value):
    snmpEngine = _engine_with_access_rows([(3, 1, "v-noauth")], models=(3,))

    # the application, unlike a SET request, may leave a row without a status
    _write(
        snmpEngine, "SNMP-VIEW-BASED-ACM-MIB", column_name, entry_name, indices, value
    )

    _check(snmpEngine, 3, 1)


def test_community_row_without_a_status_is_ignored():
    from pysnmp.proto.secmod.rfc2576 import SnmpV2cSecurityModel

    snmpEngine = engine.SnmpEngine()
    config.add_v1_system(snmpEngine, "idx", "public")
    _write(
        snmpEngine,
        "SNMP-COMMUNITY-MIB",
        "snmpCommunityName",
        "snmpCommunityEntry",
        ("new",),
        b"other",
    )
    model = SnmpV2cSecurityModel()

    assert model._com2sec(snmpEngine, rfc1902.OctetString("public"), ("127.0.0.1", 1))
    with pytest.raises(error.StatusInformation):
        model._com2sec(snmpEngine, rfc1902.OctetString("other"), ("127.0.0.1", 1))


@pytest.mark.parametrize(
    "columns",
    [
        # a row that waits for its address
        {},
        # an address that is none of its domain
        {
            "snmpTargetAddrTDomain": (1, 3, 6, 1, 6, 1, 1),
            "snmpTargetAddrTAddress": b"abc",
        },
    ],
)
def test_target_address_row_that_is_no_address_is_ignored(columns):
    from pysnmp.proto.secmod.rfc2576 import SnmpV2cSecurityModel

    snmpEngine = engine.SnmpEngine()
    config.add_v1_system(snmpEngine, "idx", "public")
    _write(
        snmpEngine,
        "SNMP-TARGET-MIB",
        "snmpTargetAddrRowStatus",
        "snmpTargetAddrEntry",
        ("new",),
        5,  # createAndWait
    )
    for column_name, value in columns.items():
        _write(
            snmpEngine,
            "SNMP-TARGET-MIB",
            column_name,
            "snmpTargetAddrEntry",
            ("new",),
            value,
        )
    model = SnmpV2cSecurityModel()

    assert model._com2sec(
        snmpEngine, rfc1902.OctetString("public"), (udp.DOMAIN_NAME, ("127.0.0.1", 1))
    )


# ---------------------------------------------------------------------------
# View families with wildcards
# ---------------------------------------------------------------------------


def _ask_about_view(families, name, check):
    snmpEngine = engine.SnmpEngine()
    config.add_context(snmpEngine, b"")
    config.add_vacm_group(snmpEngine, "grp", 2, "sec")
    config.add_vacm_access(snmpEngine, "grp", b"", 2, 1, "exact", "view", "", "")
    for subtree, mode, mask in families:
        config.add_vacm_view(snmpEngine, "view", mode, subtree, mask)
    return getattr(snmpEngine.access_control_model[3], check)(
        snmpEngine,
        2,
        rfc1902.OctetString("sec"),
        1,
        "read",
        rfc1902.OctetString(""),
        rfc1902.ObjectName(name),
    )


def _is_in_view(families, name, check="is_access_allowed"):
    try:
        _ask_about_view(families, name, check)
    except error.StatusInformation as exc:
        assert exc["errorIndication"] == errind.notInView
        return False
    return True


SYS_DESCR = (1, 3, 6, 1, 2, 1, 1, 1, 0)


@pytest.mark.parametrize(
    ("wildcard", "literal", "expected"),
    [("excluded", "included", False), ("included", "excluded", True)],
)
def test_wildcard_does_not_change_the_order_of_subtrees(wildcard, literal, expected):
    """Of two matching subtrees of one length the greater one decides."""
    families = [
        ((1, 3, 6, 1, 2, 1), literal, b""),
        # the mask makes the last sub-identifier a wildcard
        ((1, 3, 6, 1, 2, 8), wildcard, b"\xfb"),
    ]
    assert _is_in_view(families, SYS_DESCR) is expected


def test_name_shorter_than_a_wildcard_subtree():
    """A view of one table row must not break requests for other objects."""
    families = [
        ((1, 3, 6, 1, 2, 1, 1), "included", b""),
        # any column of the row with the index 3
        ((1, 3, 6, 1, 2, 1, 2, 2, 1, 0, 3), "included", b"\xff\xa0"),
    ]
    assert _is_in_view(families, SYS_DESCR)
    assert _is_in_view(families, (1, 3, 6, 1, 2, 1, 2, 2, 1, 5, 3))
    assert not _is_in_view(families, (1, 3, 6, 1, 2, 1, 2, 2, 1, 5, 4))
    assert not _is_in_view(families, (1, 3, 6, 1, 2, 1, 2, 2, 1, 5))


def test_subtree_check_does_not_relax_the_access_check():
    """Not even for the request that makes the engine read the view anew."""
    below = (1, 3, 6, 1, 2, 1, 1, 5, 0)
    assert not _is_in_view([(below, "included", b"")], below[:-1])
    assert _is_in_view([(below, "included", b"")], below[:-1], "is_subtree_visible")
    assert not _is_in_view(
        [(below, "included", b"")], below[:-2] + (6,), "is_subtree_visible"
    )
    assert not _is_in_view([(below, "excluded", b"")], below[:-1], "is_subtree_visible")
    # any column of the row with the index 3
    row = ((1, 3, 6, 1, 2, 1, 2, 2, 1, 0, 3), "included", b"\xff\xa0")
    column = (1, 3, 6, 1, 2, 1, 2, 2, 1, 7)
    assert not _is_in_view([row], column)
    assert _is_in_view([row], column, "is_subtree_visible")


@pytest.mark.parametrize(
    "name, expected",
    [
        ((1, 3, 5), (1, 3, 6, 1)),
        ((1, 3, 6, 1, 7), (1, 3, 6, 1, 7)),  # accessible
        ((1, 3, 6, 1, 4, 0), (1, 3, 6, 1, 4, 5)),
        ((1, 3, 6, 1, 4, 9), (1, 3, 6, 1, 5)),
        ((1, 3, 7), None),
    ],
)
def test_next_visible_name(name, expected):
    families = [
        ((1, 3, 6, 1), "included", b""),
        ((1, 3, 6, 1, 4), "excluded", b""),
        ((1, 3, 6, 1, 4, 5), "included", b""),
    ]
    assert _ask_about_view(families, name, "get_next_visible") == expected


def test_next_visible_name_in_a_view_of_everything():
    families = [((), "included", b""), ((1, 3, 6), "excluded", b"")]
    for name, expected in (
        ((1, 3, 5), (1, 3, 5)),
        ((1, 3, 6, 1), (1, 3, 7)),
        ((2, 1), (2, 1)),
    ):
        assert _ask_about_view(families, name, "get_next_visible") == expected
    families = [((), "excluded", b""), ((1, 3, 6), "included", b"")]
    assert _ask_about_view(families, (1, 3, 7), "get_next_visible") is None


@pytest.mark.parametrize(
    "mask, expected",
    [
        ("1.1.1.1.0", "f0"),
        (b"\xff\x2e", "ff2e"),  # 0x2e is also a dot
        (b"\xf0", "f0"),
        ("", ""),
    ],
)
def test_view_mask_notations(mask, expected):
    snmpEngine = engine.SnmpEngine()
    config.add_vacm_view(snmpEngine, "view", "included", (1, 3, 6, 1, 4), mask)
    (column,) = snmpEngine.get_mib_builder().import_symbols(
        "SNMP-VIEW-BASED-ACM-MIB", "vacmViewTreeFamilyMask"
    )
    assert bytes(column.getNextNode(column.name).syntax).hex() == expected


def test_group_row_without_a_name_is_ignored():
    from pysnmp.proto import error

    snmpEngine = _engine_with_access_rows([(3, 1, "v-noauth")], models=(3,))
    (entry,) = snmpEngine.get_mib_builder().import_symbols(
        "SNMP-VIEW-BASED-ACM-MIB", "vacmSecurityToGroupEntry"
    )
    status = entry.name + (5,) + entry.getInstIdFromIndices(3, "nameless")
    snmpEngine.message_dispatcher.mib_instrum_controller.write_variables((status, 4))
    with pytest.raises(error.StatusInformation):
        _check(snmpEngine, 3, 1, name="nameless")
    _check(snmpEngine, 3, 1)
