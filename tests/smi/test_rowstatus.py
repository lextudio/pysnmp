"""RowStatus state machine (RFC 2579, section 6 of the RowStatus description)."""

import pytest

from pysnmp.smi import builder, error

mib_builder = builder.MibBuilder()
(RowStatus,) = mib_builder.import_symbols("SNMPv2-TC", "RowStatus")

ACTIVE, NOT_IN_SERVICE, NOT_READY, CREATE_AND_GO, CREATE_AND_WAIT, DESTROY = (
    1,
    2,
    3,
    4,
    5,
    6,
)

_INCONSISTENT = error.InconsistentValueError
_CREATE = error.RowCreationWanted
_DESTROY = error.RowDestructionWanted

# (current state or None for notExists, requested value) ->
#   (exception, resulting status value, None when the row does not exist)
MATRIX = {
    # row does not exist
    (None, CREATE_AND_GO): (_CREATE, ACTIVE),
    (None, CREATE_AND_WAIT): (_CREATE, NOT_IN_SERVICE),
    (None, ACTIVE): (_INCONSISTENT, None),
    (None, NOT_IN_SERVICE): (_INCONSISTENT, None),
    (None, DESTROY): (_DESTROY, None),
    # notReady
    (NOT_READY, CREATE_AND_GO): (_INCONSISTENT, NOT_READY),
    (NOT_READY, CREATE_AND_WAIT): (_INCONSISTENT, NOT_READY),
    (NOT_READY, ACTIVE): (_INCONSISTENT, NOT_READY),
    (NOT_READY, NOT_IN_SERVICE): (_INCONSISTENT, NOT_READY),
    (NOT_READY, DESTROY): (_DESTROY, None),
    # notInService
    (NOT_IN_SERVICE, CREATE_AND_GO): (_INCONSISTENT, NOT_IN_SERVICE),
    (NOT_IN_SERVICE, CREATE_AND_WAIT): (_INCONSISTENT, NOT_IN_SERVICE),
    (NOT_IN_SERVICE, ACTIVE): (None, ACTIVE),
    (NOT_IN_SERVICE, NOT_IN_SERVICE): (None, NOT_IN_SERVICE),
    (NOT_IN_SERVICE, DESTROY): (_DESTROY, None),
    # active
    (ACTIVE, CREATE_AND_GO): (_INCONSISTENT, ACTIVE),
    (ACTIVE, CREATE_AND_WAIT): (_INCONSISTENT, ACTIVE),
    (ACTIVE, ACTIVE): (None, ACTIVE),
    (ACTIVE, NOT_IN_SERVICE): (None, NOT_IN_SERVICE),
    (ACTIVE, DESTROY): (_DESTROY, None),
}


@pytest.mark.parametrize(("current", "requested"), sorted(MATRIX, key=str))
def test_row_status_transition(current, requested):
    exc_type, expected = MATRIX[(current, requested)]
    instance = RowStatus() if current is None else RowStatus(current)

    if exc_type is None:
        assert int(instance.setValue(requested)) == expected
        return

    with pytest.raises(exc_type) as exc:
        instance.setValue(requested)

    # a row that does not exist (any more) is reported as notExists(0)
    assert int(exc.value.get("syntax")) == (expected or 0)
