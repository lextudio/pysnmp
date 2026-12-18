"""What a SET request may not do, however it is put together."""

from unittest import mock

import pytest

from pysnmp.proto.api import v2c
from pysnmp.smi import builder, error, instrum

ENTRY = (1, 3, 6, 6, 1, 5)
INDEX, TEXT, NUMBER, STATUS = 1, 2, 3, 4
CREATE_AND_GO = 4
SCALAR = (1, 3, 6, 6, 2)

# what the command responder passes, with an access control that allows all
OVER_SNMP = {"acFun": lambda *args, **kwargs: None}


def cell(column, row="a"):
    return ENTRY + (column, len(row)) + tuple(row.encode())


class Mib:
    def __init__(self):
        mib_builder = builder.MibBuilder()
        table, entry, column, scalar, instance = mib_builder.import_symbols(
            "SNMPv2-SMI",
            "MibTable",
            "MibTableRow",
            "MibTableColumn",
            "MibScalar",
            "MibScalarInstance",
        )
        (row_status,) = mib_builder.import_symbols("SNMPv2-TC", "RowStatus")
        self.entry = entry(ENTRY).setIndexNames((0, "__TEST-MIB", "testIndex"))
        self.text = column(ENTRY + (TEXT,), v2c.OctetString()).setMaxAccess(
            "read-create"
        )
        self.number = column(ENTRY + (NUMBER,), v2c.Integer32(123)).setMaxAccess(
            "read-create"
        )
        mib_builder.export_symbols(
            "__TEST-MIB",
            testTable=table(ENTRY[:-1]),
            testEntry=self.entry,
            testIndex=column(ENTRY + (INDEX,), v2c.OctetString()),
            testText=self.text,
            testNumber=self.number,
            testStatus=column(ENTRY + (STATUS,), row_status()).setMaxAccess(
                "read-create"
            ),
            testScalar=scalar(SCALAR, v2c.OctetString()).setMaxAccess("read-write"),
            testScalarInstance=instance(SCALAR, (0,), v2c.OctetString(b"old")),
        )
        self.controller = instrum.MibInstrumController(mib_builder)

    def set(self, *var_binds, **context):
        return self.controller.write_variables(*var_binds, **context)

    def get(self, *names):
        values = self.controller.read_variables(*((name, None) for name in names))
        return [value.prettyPrint() for _, value in values]


@pytest.fixture
def mib():
    return Mib()


@pytest.mark.parametrize(
    "value",
    [
        v2c.Integer32(5),
        v2c.Counter64(5),
        v2c.ObjectIdentifier((1, 3)),
        v2c.IpAddress("1.2.3.4"),
        v2c.Null(""),
    ],
)
def test_value_of_another_type_is_refused(mib, value):
    with pytest.raises(error.WrongTypeError) as raised:
        mib.set((SCALAR + (0,), value), **OVER_SNMP)
    assert raised.value["idx"] == 0
    assert mib.get(SCALAR + (0,)) == ["old"]

    with pytest.raises(error.WrongTypeError):
        mib.set(
            (cell(STATUS), v2c.Integer32(CREATE_AND_GO)),
            (cell(TEXT), value),
            **OVER_SNMP,
        )
    assert mib.get(cell(TEXT)) == ["No Such Instance currently exists at this OID"]


def test_value_of_the_type_of_the_object_is_taken(mib):
    mib.set((SCALAR + (0,), v2c.OctetString(b"new")), **OVER_SNMP)
    assert mib.get(SCALAR + (0,)) == ["new"]


def test_application_may_pass_what_converts(mib):
    mib.set((SCALAR + (0,), "new"))
    mib.set((SCALAR + (0,), v2c.Integer32(5)))
    assert mib.get(SCALAR + (0,)) == ["5"]


def test_value_that_does_not_convert_is_a_wrong_value(mib):
    # as an integer object would be given by the application
    with pytest.raises(error.WrongValueError):
        mib.set(
            (cell(STATUS), CREATE_AND_GO), (cell(NUMBER), v2c.ObjectIdentifier((1, 3)))
        )
    assert mib.get(cell(NUMBER)) == ["No Such Instance currently exists at this OID"]


def test_row_is_created_through_any_of_its_columns(mib):
    # as it has been: the status may follow in another request
    mib.set((cell(TEXT), v2c.OctetString(b"x")), **OVER_SNMP)
    mib.set((cell(STATUS), v2c.Integer32(CREATE_AND_GO)), **OVER_SNMP)
    assert mib.get(cell(TEXT), cell(NUMBER), cell(STATUS)) == ["x", "123", "active"]


@pytest.mark.parametrize(
    "instance",
    [
        (3, 97, 300, 97),  # no octet
        (2, 97, 2**32),
    ],
)
def test_row_whose_instance_does_not_fit_the_index(mib, instance):
    with pytest.raises(error.NoCreationError):
        mib.set(
            (ENTRY + (STATUS,) + instance, v2c.Integer32(CREATE_AND_GO)), **OVER_SNMP
        )


@pytest.mark.parametrize("phase", ["writeTest", "writeCommit"])
def test_failure_of_a_managed_object_is_a_general_error(mib, phase):
    mib.set(
        (cell(STATUS), v2c.Integer32(CREATE_AND_GO)),
        (cell(TEXT), v2c.OctetString(b"old")),
        **OVER_SNMP,
    )

    def failing(var_bind, **context):
        raise RuntimeError("out of order")

    with mock.patch.object(mib.number, phase, failing):
        with pytest.raises(error.GenError) as raised:
            mib.set(
                (cell(TEXT), v2c.OctetString(b"new")),
                (cell(NUMBER), v2c.Integer32(7)),
                **OVER_SNMP,
            )
    assert raised.value["idx"] == 1
    assert isinstance(raised.value.__cause__, RuntimeError)
    # nothing is kept of the request
    assert mib.get(cell(TEXT), cell(NUMBER)) == ["old", "123"]

    mib.set((cell(TEXT), v2c.OctetString(b"new")), **OVER_SNMP)
    assert mib.get(cell(TEXT)) == ["new"]


def test_change_of_one_column_is_seen_through_the_others(mib):
    mib.set(
        (cell(STATUS), v2c.Integer32(CREATE_AND_GO)),
        (cell(TEXT), v2c.OctetString(b"old")),
        **OVER_SNMP,
    )
    before = mib.text.branchVersionId, mib.entry.branchVersionId

    mib.set((cell(NUMBER), v2c.Integer32(7)), **OVER_SNMP)

    assert mib.text.branchVersionId > before[0]
    assert mib.entry.branchVersionId > before[1]
