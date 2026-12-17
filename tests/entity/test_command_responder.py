"""Command responders handling requests fed to the message dispatcher."""

from pyasn1.codec.ber import decoder, encoder

from pysnmp.entity import config, engine
from pysnmp.entity.rfc3413 import cmdrsp, context
from pysnmp.proto import rfc1905
from pysnmp.proto.api import v2c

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


def test_variables_of_one_request_do_not_affect_each_other():
    agent = Agent(("included", (1, 3, 6, 1, 2, 1)), ("excluded", SYS_NAME))
    names = [(1, 3)]
    while True:  # every instance in the view
        _, ((name, value),) = agent.request(v2c.GetNextRequestPDU, names[-1:])
        if isinstance(value, rfc1905.EndOfMibView):
            break
        names.append(name)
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
    is_access_allowed = vacm.is_access_allowed

    def count(*args):
        checks.append(args)
        return is_access_allowed(*args)

    vacm.is_access_allowed = count
    outside = (1, 3, 6, 1, 3)
    agent.request(v2c.GetNextRequestPDU, [outside])
    single = len(checks)

    for names, repetitions in ([outside] * 200, None), ([outside], 60):
        checks.clear()
        pdu_class = (
            v2c.GetNextRequestPDU if repetitions is None else v2c.GetBulkRequestPDU
        )
        _, var_binds = agent.request(pdu_class, names, repetitions)
        assert all(isinstance(v, rfc1905.EndOfMibView) for _, v in var_binds)
        assert len(checks) <= single
