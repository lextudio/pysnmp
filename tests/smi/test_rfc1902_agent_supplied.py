"""What an agent returns must resolve against the MIB, however ill-fitting."""

import pytest

from pysnmp.proto import rfc1902
from pysnmp.smi import builder, view
from pysnmp.smi.rfc1902 import ObjectIdentity, ObjectType

USM_USER_STATUS = (1, 3, 6, 1, 6, 3, 15, 1, 2, 2, 1, 13)
SYS_CONTACT = (1, 3, 6, 1, 2, 1, 1, 4, 0)
SYS_OBJECT_ID = (1, 3, 6, 1, 2, 1, 1, 2, 0)


@pytest.fixture
def mib_view():
    mib_builder = builder.MibBuilder()
    mib_builder.load_modules("SNMPv2-MIB", "SNMP-USER-BASED-SM-MIB")
    return view.MibViewController(mib_builder)


@pytest.mark.parametrize(
    "instance",
    [
        (5, 300, 1, 2, 3, 4, 1, 97),  # an octet above 255
        (40, 1, 2),  # shorter than its length says
        (2**32 - 1,),
        (),
    ],
)
def test_instance_that_does_not_fit_the_index(mib_view, instance):
    var_bind = ObjectType(
        ObjectIdentity(USM_USER_STATUS + instance), rfc1902.Integer32(1)
    ).resolve_with_mib(mib_view)

    assert tuple(var_bind[0]) == USM_USER_STATUS + instance
    assert var_bind[0].get_mib_symbol()[:2] == (
        "SNMP-USER-BASED-SM-MIB",
        "usmUserStatus",
    )
    assert var_bind[0].prettyPrint().startswith("SNMP-USER-BASED-SM-MIB::usmUserStatus")
    assert var_bind.prettyPrint()


def test_instance_that_fits_the_index_is_decoded(mib_view):
    instance = (5, 1, 2, 3, 4, 5, 1, 97)
    var_bind = ObjectType(
        ObjectIdentity(USM_USER_STATUS + instance), rfc1902.Integer32(1)
    ).resolve_with_mib(mib_view)

    engine_id, user_name = var_bind[0].get_mib_symbol()[2]
    assert engine_id.asOctets() == b"\x01\x02\x03\x04\x05"
    assert user_name.asOctets() == b"a"
    assert var_bind[1].prettyPrint() == "active"


@pytest.mark.parametrize(
    "value",
    [
        rfc1902.Integer32(-5),
        rfc1902.Counter64(2**64 - 1),
        rfc1902.ObjectIdentifier((1, 3)),
        rfc1902.IpAddress("1.2.3.4"),
        rfc1902.TimeTicks(7),
    ],
)
def test_value_of_another_type_stays_as_it_came(mib_view, value):
    var_bind = ObjectType(ObjectIdentity(SYS_CONTACT), value).resolve_with_mib(mib_view)

    assert var_bind[1] is value
    assert var_bind[1].prettyPrint() == value.prettyPrint()
    assert var_bind.prettyPrint().startswith("SNMPv2-MIB::sysContact.0 = ")


def test_value_of_the_type_of_the_mib_is_still_cast(mib_view):
    var_bind = ObjectType(
        ObjectIdentity(SYS_CONTACT), rfc1902.OctetString("admin")
    ).resolve_with_mib(mib_view)
    assert var_bind[1].__class__.__name__ == "DisplayString"
    assert var_bind[1].prettyPrint() == "admin"

    var_bind = ObjectType(
        ObjectIdentity(SYS_OBJECT_ID), rfc1902.ObjectIdentifier(SYS_CONTACT)
    ).resolve_with_mib(mib_view)
    assert var_bind[1].prettyPrint() == "SNMPv2-MIB::sysContact.0"
