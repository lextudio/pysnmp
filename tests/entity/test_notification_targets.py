"""Which of its targets a notification is sent to."""

from unittest import mock

import pytest

from pysnmp.carrier.asyncio.dgram import udp
from pysnmp.carrier.asyncio.dispatch import AsyncioDispatcher
from pysnmp.entity import config, engine
from pysnmp.entity.rfc3413 import ntforg
from pysnmp.proto.api import v2c
from pysnmp.smi.error import SmiError

COLD_START = (1, 3, 6, 1, 6, 3, 1, 1, 5, 1)
SNMP_TRAP_OID = (1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0)
PRIVATE = ((1, 3, 6, 1, 4, 1, 99, 1, 0), v2c.OctetString("private"))
EVERYTHING = (1, 3, 6)
PORT_A, PORT_B = 1001, 1002


def make_engine(view_a=EVERYTHING, view_b=EVERYTHING):
    """Two managers, "a" and "b", each with its own notify view."""
    snmp_engine = engine.SnmpEngine()
    config.add_transport(
        snmp_engine, udp.DOMAIN_NAME, udp.UdpAsyncioTransport().open_client_mode()
    )
    for name, port, view in ("a", PORT_A, view_a), ("b", PORT_B, view_b):
        config.add_v1_system(snmp_engine, name + "-area", name)
        config.add_target_parameters(
            snmp_engine, name + "-creds", name + "-area", "noAuthNoPriv", 1
        )
        config.add_target_address(
            snmp_engine,
            name + "-nms",
            udp.DOMAIN_NAME,
            ("127.0.0.1", port),
            name + "-creds",
            tagList="managers",
        )
        config.add_vacm_user(
            snmp_engine, 2, name + "-area", "noAuthNoPriv", (), (), view
        )
    config.add_notification_target(
        snmp_engine, "my-notification", "my-filter", "managers", "trap"
    )
    config.add_context(snmp_engine, "")
    return snmp_engine


def send(snmp_engine, *var_binds, context_name=""):
    """Return the ports the notification has been sent to."""
    ports = []

    def send_message(self, message, domain, address):
        ports.append(tuple(address)[1])

    with mock.patch.object(AsyncioDispatcher, "send_message", send_message):
        ntforg.NotificationOriginator().send_varbinds(
            snmp_engine,
            "my-notification",
            None,
            context_name,
            [(SNMP_TRAP_OID, v2c.ObjectIdentifier(COLD_START)), *var_binds],
        )
    snmp_engine.close_dispatcher()
    return sorted(ports)


def write(snmp_engine, mib, entry_name, column_name, index, value):
    builder = snmp_engine.get_mib_builder()
    entry, column = builder.import_symbols(mib, entry_name, column_name)
    snmp_engine.message_dispatcher.mib_instrum_controller.write_variables(
        (column.name + entry.getInstIdFromIndices(index), value),
        snmpEngine=snmp_engine,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("context_name", ["", b"", v2c.OctetString("")])
async def test_every_target_gets_it(context_name):
    # the default context may be named in any of these ways
    assert send(make_engine(), context_name=context_name) == [PORT_A, PORT_B]
    assert send(make_engine(), PRIVATE, context_name=context_name) == [
        PORT_A,
        PORT_B,
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "view_a, view_b, expected",
    [
        ((1, 3, 6, 1, 6), EVERYTHING, [PORT_B]),
        (EVERYTHING, (1, 3, 6, 1, 6), [PORT_A]),
        ((1, 3, 6, 1, 6), (1, 3, 6, 1, 6), []),
    ],
)
async def test_object_out_of_the_view_of_one_target(view_a, view_b, expected):
    assert send(make_engine(view_a, view_b), PRIVATE) == expected


@pytest.mark.asyncio
async def test_notification_out_of_the_view_of_one_target():
    # the view of "a" has the object, but not the notification itself
    snmp_engine = make_engine(view_a=(1, 3, 6, 1, 4))
    assert send(snmp_engine, PRIVATE) == [PORT_B]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "entry_name, column_name, index",
    [
        ("snmpTargetAddrEntry", "snmpTargetAddrRowStatus", "a-nms"),
        ("snmpTargetParamsEntry", "snmpTargetParamsRowStatus", "a-creds"),
    ],
)
async def test_target_out_of_service(entry_name, column_name, index):
    snmp_engine = make_engine()
    write(snmp_engine, "SNMP-TARGET-MIB", entry_name, column_name, index, 2)
    assert send(snmp_engine) == [PORT_B]


@pytest.mark.asyncio
async def test_notification_out_of_service():
    snmp_engine = make_engine()
    write(
        snmp_engine,
        "SNMP-NOTIFICATION-MIB",
        "snmpNotifyEntry",
        "snmpNotifyRowStatus",
        "my-notification",
        2,
    )
    with pytest.raises(SmiError):
        send(snmp_engine)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "column_name, value",
    [
        ("snmpTargetAddrTDomain", (1, 3, 6, 1, 6, 1, 9)),  # none we have
        ("snmpTargetAddrTAddress", b"abc"),  # no address of its domain
        ("snmpTargetAddrParams", b"missing"),
    ],
)
async def test_target_that_is_not_in_order(column_name, value):
    snmp_engine = make_engine()
    write(
        snmp_engine,
        "SNMP-TARGET-MIB",
        "snmpTargetAddrEntry",
        column_name,
        "a-nms",
        value,
    )
    assert send(snmp_engine) == [PORT_B]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "column_name, value",
    [
        ("snmpTargetAddrRowStatus", 5),  # createAndWait
        ("snmpTargetAddrTagList", b"managers"),
    ],
)
async def test_target_row_that_is_not_complete(column_name, value):
    snmp_engine = make_engine()
    write(
        snmp_engine, "SNMP-TARGET-MIB", "snmpTargetAddrEntry", column_name, "new", value
    )
    assert send(snmp_engine) == [PORT_A, PORT_B]
