"""Command responders handling requests fed to the message dispatcher."""

import pytest
from pyasn1.codec.ber import decoder, encoder

from pysnmp.entity import config, engine
from pysnmp.entity.rfc3413 import cmdrsp, context, ntfrcv
from pysnmp.proto import rfc1902, rfc1905
from pysnmp.proto.api import v1, v2c

SYSTEM = (1, 3, 6, 1, 2, 1, 1)
SYS_CONTACT = SYSTEM + (4, 0)
SYS_NAME = SYSTEM + (5, 0)
SYS_LOCATION = SYSTEM + (6, 0)


class Agent:
    """An SNMP engine with command responders and no network."""

    def __init__(self, *families):
        self.engine = engine.SnmpEngine()
        config.add_v1_system(self.engine, "reader", "public")
        config.add_context(self.engine, b"")
        for model in (1, 2):
            config.add_vacm_group(self.engine, "group", model, "reader")
            config.add_vacm_access(
                self.engine, "group", b"", model, 1, "exact", "view", "", ""
            )
        for mode, subtree in families:
            config.add_vacm_view(self.engine, "view", mode, subtree, b"")
        snmp_context = context.SnmpContext(self.engine)
        self.responders = [
            responder(self.engine, snmp_context)
            for responder in (
                cmdrsp.GetCommandResponder,
                cmdrsp.NextCommandResponder,
                cmdrsp.BulkCommandResponder,
            )
        ]
        self.sent = []
        self.engine.transport_dispatcher = self

    def send_message(self, message, domain, address):
        self.sent.append(message)

    def receive(self, message):
        self.engine.message_dispatcher.receive_message(
            self.engine, (1, 3, 6, 1, 6, 1, 1), ("127.0.0.1", 161), message
        )

    def request(self, pdu_class, names, repetitions=None, non_repeaters=0):
        """Return the status and the variables of the response."""
        pdu = pdu_class()
        if repetitions is None:
            v2c.apiPDU.set_defaults(pdu)
        else:
            v2c.apiBulkPDU.set_defaults(pdu)
            v2c.apiBulkPDU.set_non_repeaters(pdu, non_repeaters)
            v2c.apiBulkPDU.set_max_repetitions(pdu, repetitions)
        v2c.apiPDU.set_varbinds(pdu, [(name, v2c.null) for name in names])
        self.receive(_message(v2c, pdu))
        response, _ = decoder.decode(self.sent.pop(), asn1Spec=v2c.Message())
        pdu = v2c.apiMessage.get_pdu(response)
        return int(v2c.apiPDU.get_error_status(pdu)), [
            (tuple(name), value) for name, value in v2c.apiPDU.get_varbinds(pdu)
        ]

    def assert_no_state(self):
        for responder in self.responders:
            assert not responder._CommandResponderBase__pendingReqs
        dispatcher = self.engine.message_dispatcher
        assert not dispatcher._MsgAndPduDispatcher__transportInfo
        for model in self.engine.message_processing_subsystems.values():
            assert not model._cache._Cache__stateReferenceIndex
        for model in self.engine.security_models.values():
            assert model._cache.is_empty()

    def parse_errors(self):
        (counter,) = self.engine.get_mib_builder().import_symbols(
            "__SNMPv2-MIB", "snmpInASNParseErrs"
        )
        return int(counter.syntax)

    def walk(self, start):
        """Return the names of all instances after *start*."""
        names = []
        while True:
            _, ((name, value),) = self.request(v2c.GetNextRequestPDU, [start])
            if isinstance(value, rfc1905.EndOfMibView):
                return names
            names.append(name)
            start = name


def _message(module, pdu):
    message = module.Message()
    module.apiMessage.set_defaults(message)
    module.apiMessage.set_community(message, "public")
    module.apiMessage.set_pdu(message, pdu)
    return encoder.encode(message)


def test_next_does_not_return_an_excluded_instance():
    """The view applies to the instance returned, not to its column."""
    agent = Agent(("included", SYSTEM), ("excluded", SYS_NAME))

    status, var_binds = agent.request(v2c.GetNextRequestPDU, [SYS_CONTACT])
    assert (status, var_binds[0][0]) == (0, SYS_LOCATION)

    status, var_binds = agent.request(v2c.GetBulkRequestPDU, [SYSTEM], repetitions=20)
    names = [name for name, _ in var_binds]
    assert status == 0 and SYS_CONTACT in names and SYS_LOCATION in names
    assert SYS_NAME not in names


def test_next_finds_the_only_instance_in_the_view():
    """The column of the instance does not have to be in the view."""
    agent = Agent(("included", SYS_NAME))
    assert agent.walk((1, 3)) == [SYS_NAME]


def test_next_goes_on_after_an_excluded_instance():
    column = (1, 3, 6, 1, 6, 3, 18, 1, 1, 1, 3)  # snmpCommunitySecurityName
    agent = Agent(("included", column))
    for name in ("a", "b", "c"):
        config.add_v1_system(agent.engine, name, name)
    rows = agent.walk(column)
    assert len(rows) >= 3

    config.add_vacm_view(agent.engine, "view", "excluded", rows[1], b"")
    assert agent.walk(column) == rows[:1] + rows[2:]
    _, ((name, _),) = agent.request(v2c.GetNextRequestPDU, [rows[1]])
    assert name == rows[2]


def test_next_skips_columns_outside_the_view_at_once():
    """No instance is looked at if none of the column may be in the view."""
    agent = Agent(("included", SYS_NAME))
    vacm = agent.engine.access_control_model[3]
    is_access_allowed = vacm.is_access_allowed
    checked = []

    def record(*args):
        checked.append(tuple(args[-1]))
        return is_access_allowed(*args)

    vacm.is_access_allowed = record
    agent.walk((1, 3))
    assert set(checked) == {SYS_NAME}


def test_variables_of_one_request_do_not_affect_each_other():
    agent = Agent(("included", (1, 3, 6, 1, 2, 1)), ("excluded", SYS_NAME))
    names = agent.walk((1, 3))
    names += [SYS_NAME, SYSTEM, (1, 3, 6, 1, 2), (1, 3, 6, 1, 6), (2, 1)]
    expected = [agent.request(v2c.GetNextRequestPDU, [name])[1][0][0] for name in names]

    for order in (1, -1):
        _, var_binds = agent.request(v2c.GetNextRequestPDU, names[::order])
        assert [name for name, _ in var_binds] == expected[::order]


def test_search_is_shared_by_the_variables_of_a_request():
    """Many variables next to which nothing is in the view stay cheap."""
    agent = Agent(("included", SYSTEM))
    checks = []
    vacm = agent.engine.access_control_model[3]

    def counted(check):
        def count(*args):
            checks.append(args)
            return check(*args)

        return count

    vacm.is_access_allowed = counted(vacm.is_access_allowed)
    vacm.is_subtree_visible = counted(vacm.is_subtree_visible)
    outside = (1, 3, 6, 1, 3)
    agent.request(v2c.GetNextRequestPDU, [outside])
    single = len(checks)
    assert single

    for names, repetitions in ([outside] * 200, None), ([outside], 60):
        checks.clear()
        pdu_class = (
            v2c.GetNextRequestPDU if repetitions is None else v2c.GetBulkRequestPDU
        )
        _, var_binds = agent.request(pdu_class, names, repetitions)
        assert all(isinstance(v, rfc1905.EndOfMibView) for _, v in var_binds)
        assert len(checks) <= single


@pytest.mark.parametrize(
    ("variables", "repetitions", "non_repeaters", "expected"),
    [(100, 10, 0, 64), (100, 10, 10, 74), (10, 10, 0, 60), (3, 0, 0, 0), (3, 0, 2, 2)],
)
def test_bulk_of_any_shape_is_answered(variables, repetitions, non_repeaters, expected):
    agent = Agent(("included", SYSTEM))
    status, var_binds = agent.request(
        v2c.GetBulkRequestPDU, [SYSTEM] * variables, repetitions, non_repeaters
    )
    assert (status, len(var_binds)) == (0, expected)


def test_failed_request_leaves_no_state():
    agent = Agent(("included", SYSTEM))

    def fail(*args, **kwargs):
        raise RuntimeError("bug in the application")

    agent.responders[0].handle_management_operation = fail
    with pytest.raises(RuntimeError):
        agent.request(v2c.GetRequestPDU, [SYS_NAME])
    agent.assert_no_state()


def test_malformed_trap_is_dropped():
    agent = Agent(("included", SYSTEM))
    before = agent.parse_errors()
    received = []
    ntfrcv.NotificationReceiver(agent.engine, lambda *args: received.append(args))
    trap = v1.TrapPDU()
    v1.apiTrapPDU.set_defaults(trap)
    message = bytearray(_message(v1, trap))
    generic_trap = message.index(b"\x02\x01\x00\x02\x01\x00\x43")
    message[generic_trap + 2] = 99

    agent.receive(bytes(message))
    assert not received
    assert agent.parse_errors() == before + 1
    agent.assert_no_state()


@pytest.mark.parametrize(
    "message",
    [
        # not a SEQUENCE
        "612602010104067075626c6963a037020101020100020100300e300c06082b060102010101000500",
        # indefinite length
        "304502010104067075626c6963a3380204009baa16020100020100302a308006082b0601020101"
        "05000500300c06082b067f02010105000500300c06082b0601020101050005",
    ],
)
def test_malformed_message_is_counted(message):
    agent = Agent(("included", SYSTEM))
    before = agent.parse_errors()
    agent.receive(bytes.fromhex(message))
    assert agent.parse_errors() == before + 1
    assert not agent.sent
    agent.assert_no_state()


def test_unreadable_variable_does_not_spoil_the_others():
    agent = Agent(("included", SYS_NAME))
    names = [SYS_CONTACT, SYS_NAME, SYS_NAME + (1,), SYS_NAME[:-1]]
    status, var_binds = agent.request(v2c.GetRequestPDU, names)
    assert status == 0
    assert [name for name, _ in var_binds] == names
    contact, name, below, column = (value for _, value in var_binds)
    assert isinstance(contact, rfc1905.NoSuchObject)
    assert isinstance(name, rfc1902.OctetString)
    assert isinstance(below, rfc1905.NoSuchInstance)
    assert isinstance(column, rfc1905.NoSuchObject)


class TestSet:
    @pytest.fixture
    def agent(self):
        agent = Agent(("included", SYS_NAME))
        config.add_vacm_access(
            agent.engine, "group", b"", 2, 1, "exact", "view", "write", ""
        )
        config.add_vacm_view(agent.engine, "write", "included", (1, 3, 6), b"")
        agent.responders.append(
            cmdrsp.SetCommandResponder(agent.engine, context.SnmpContext(agent.engine))
        )
        return agent

    def set(self, agent, *var_binds):
        pdu = v2c.SetRequestPDU()
        v2c.apiPDU.set_defaults(pdu)
        v2c.apiPDU.set_varbinds(pdu, var_binds)
        agent.receive(_message(v2c, pdu))
        response, _ = decoder.decode(agent.sent.pop(), asn1Spec=v2c.Message())
        pdu = v2c.apiMessage.get_pdu(response)
        return (
            v2c.apiPDU.get_error_status(pdu).prettyPrint(),
            int(v2c.apiPDU.get_error_index(pdu)),
            [value.prettyPrint() for _, value in v2c.apiPDU.get_varbinds(pdu)],
        )

    def test_variable_that_can_not_be_read(self, agent):
        """It has been set, so this is not an error."""
        value = rfc1902.OctetString("here")
        assert self.set(agent, (SYS_LOCATION, value)) == ("noError", 0, ["here"])

    @pytest.mark.parametrize("position", [0, 1, 2])
    def test_error_index(self, agent, position):
        value = rfc1902.OctetString("x")
        names = [SYS_CONTACT, SYS_NAME, SYS_LOCATION]
        names[position] = SYSTEM + (1, 0)  # sysDescr is read-only
        status, index, _ = self.set(agent, *((name, value) for name in names))
        assert (status, index) == ("notWritable", position + 1)


def test_walk_jumps_to_the_next_visible_row(monkeypatch):
    """The cost does not depend on the number of rows outside the view."""
    column = (1, 3, 6, 1, 6, 3, 18, 1, 1, 1, 3)  # snmpCommunitySecurityName
    agent = Agent(("included", column))
    for i in range(40):
        config.add_v1_system(agent.engine, "c%02d" % i, "c%02d" % i)
    rows = agent.walk(column)

    config.add_vacm_view(agent.engine, "view", "excluded", column, b"")
    visible = [rows[20], rows[35]]
    for row in visible:
        config.add_vacm_view(agent.engine, "view", "included", row, b"")

    acm = agent.engine.access_control_model[3]
    checks = []
    check = acm.is_access_allowed
    monkeypatch.setattr(
        acm, "is_access_allowed", lambda *args: checks.append(args) or check(*args)
    )
    assert agent.walk(column) == visible
    assert len(checks) < 40


def test_walk_in_a_view_of_everything_but_some():
    agent = Agent(("included", ()), ("excluded", SYS_CONTACT))
    names = agent.walk(SYSTEM)
    assert SYS_NAME in names
    assert SYS_CONTACT not in names
