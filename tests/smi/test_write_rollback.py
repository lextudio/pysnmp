"""A SET that fails must leave everything as it was."""

from unittest import mock

import pytest

from pysnmp.proto import rfc1905
from pysnmp.proto.api import v2c
from pysnmp.smi import builder, error, instrum

ENTRY = (1, 3, 6, 6, 1, 5)
INDEX, TEXT, NUMBER, STATUS = 1, 2, 3, 4
ACTIVE, NOT_IN_SERVICE, CREATE_AND_GO, CREATE_AND_WAIT, DESTROY = 1, 2, 4, 5, 6


def cell(column, row="a"):
    return ENTRY + (column, len(row)) + tuple(row.encode())


class Table:
    def __init__(self):
        mib_builder = builder.MibBuilder()
        table, entry, column = mib_builder.import_symbols(
            "SNMPv2-SMI", "MibTable", "MibTableRow", "MibTableColumn"
        )
        (row_status,) = mib_builder.import_symbols("SNMPv2-TC", "RowStatus")
        self.number = column(ENTRY + (NUMBER,), v2c.Integer32(123))
        mib_builder.export_symbols(
            "__TEST-MIB",
            testTable=table(ENTRY[:-1]),
            testEntry=entry(ENTRY).setIndexNames((0, "__TEST-MIB", "testIndex")),
            testIndex=column(ENTRY + (INDEX,), v2c.OctetString()),
            testText=column(ENTRY + (TEXT,), v2c.OctetString()),
            testNumber=self.number,
            testStatus=column(ENTRY + (STATUS,), row_status()),
        )
        self.controller = instrum.MibInstrumController(mib_builder)

    def set(self, *var_binds):
        try:
            self.controller.write_variables(*var_binds)
        finally:
            assert not list(self.leftovers())

    def leftovers(self):
        """Find what is kept of a request, which must be nothing."""
        (entry,) = self.controller.get_mib_builder().import_symbols(
            "__TEST-MIB", "testEntry"
        )
        nodes = [entry]
        for column in entry._vars.values():
            nodes += [column, *column._vars.values()]
        for node in nodes:
            for attribute, value in vars(node).items():
                if attribute.endswith((
                    "Instances",
                    "__rowOpWanted",
                    "__rowActions",
                    "wSyntax",
                    "dSyntax",
                )):
                    if value is not None and value != {}:
                        yield node.name, attribute, value

    def rows(self, *rows):
        """Return the values of whole rows."""
        names = [cell(c, row) for row in rows or "ab" for c in (TEXT, NUMBER, STATUS)]
        values = self.controller.read_variables(*((name, None) for name in names))
        return [value.prettyPrint() for _, value in values]

    def fail(self, *var_binds):
        """Let the commit of the number column fail for each row."""
        before = self.rows()
        commit = self.number.writeCommit

        def failing_commit(var_bind, **context):
            try:
                commit(var_bind, **context)
            finally:
                raise error.CommitFailedError()

        with mock.patch.object(self.number, "writeCommit", failing_commit):
            with pytest.raises(error.CommitFailedError):
                self.set(*var_binds)
        assert self.rows() == before


@pytest.fixture
def table():
    table = Table()
    table.set((cell(TEXT), b"old"), (cell(STATUS), CREATE_AND_GO))
    assert table.rows("a") == ["old", "123", "active"]
    return table


NUMBER_7 = cell(NUMBER), 7


@pytest.mark.parametrize(
    "var_binds",
    [
        [NUMBER_7],
        [(cell(TEXT), b"new"), NUMBER_7],
        # not reached before the failure
        [NUMBER_7, (cell(TEXT), b"new")],
        [NUMBER_7, (cell(STATUS), NOT_IN_SERVICE)],
        # rows that come and go
        [(cell(STATUS, "b"), CREATE_AND_GO), NUMBER_7],
        [NUMBER_7, (cell(STATUS, "b"), CREATE_AND_GO)],
        [(cell(STATUS, "b"), CREATE_AND_GO), (cell(NUMBER, "b"), 7)],
        [(cell(NUMBER, "b"), 7), (cell(STATUS, "b"), CREATE_AND_GO)],
        [NUMBER_7, (cell(STATUS), DESTROY)],
    ],
)
def test_failed_commit_changes_nothing(table, var_binds):
    table.fail(*var_binds)
    # nor does it get in the way of the next requests
    table.set((cell(TEXT), b"new"), NUMBER_7, (cell(STATUS, "b"), CREATE_AND_GO))
    assert table.rows("a") == ["new", "7", "active"]
    table.set((cell(STATUS), DESTROY))
    assert "active" not in table.rows("a")


def test_row_can_not_be_created_and_destroyed_at_once(table):
    for actions in ((CREATE_AND_GO, DESTROY), (DESTROY, CREATE_AND_GO)):
        with pytest.raises(error.InconsistentValueError):
            table.set(*((cell(STATUS, "b"), action) for action in actions))
        assert "active" not in table.rows("b")


def test_destroying_a_missing_row_does_not_create_it(table):
    before = table.rows("b")
    table.set((cell(STATUS, "b"), DESTROY))
    assert table.rows("b") == before
    ((_, value),) = table.controller.read_next_variables((cell(STATUS), None))
    assert isinstance(value, rfc1905.EndOfMibView)


def test_row_may_be_changed_and_destroyed_at_once(table):
    table.set((cell(TEXT), b"new"), (cell(STATUS), DESTROY))
    assert "active" not in table.rows("a")


def test_refused_request_leaves_nothing_behind(table):
    for row in "ab":
        for actions in ((CREATE_AND_GO, DESTROY), (DESTROY, CREATE_AND_WAIT)):
            var_binds = [(cell(STATUS, row), action) for action in actions]
            with pytest.raises(error.InconsistentValueError):
                table.set((cell(TEXT, row), b"new"), *var_binds)
    assert table.rows("a") == ["old", "123", "active"]


def test_error_names_the_variable(table):
    with pytest.raises(error.InconsistentValueError) as exc:
        table.set((cell(TEXT), b"new"), (cell(STATUS), CREATE_AND_GO))
    assert exc.value["idx"] == 1
