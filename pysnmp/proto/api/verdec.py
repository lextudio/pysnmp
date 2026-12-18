#
# This file is part of pysnmp software.
#
# Copyright (c) 2005-2020, Ilya Etingof <etingof@gmail.com>
# License: https://www.pysnmp.com/pysnmp/license.html
#
from pyasn1.codec.ber import decoder, eoo
from pyasn1.error import PyAsn1Error
from pyasn1.type import univ
from pysnmp.proto.error import ProtocolError


def decode_message_version(wholeMsg):
    """Decode SNMP version from the message."""
    try:
        seq, wholeMsg = decoder.decode(
            wholeMsg,
            asn1Spec=univ.Sequence(),
            recursiveFlag=False,
            substrateFun=lambda a, b, c: (a, b[:c]),
        )
        ver, wholeMsg = decoder.decode(
            wholeMsg,
            asn1Spec=univ.Integer(),
            recursiveFlag=False,
            substrateFun=lambda a, b, c: (a, b[:c]),
        )
        if eoo.endOfOctets.isSameTypeWith(ver):
            raise ProtocolError("EOO at SNMP version component")
        return ver
    except (PyAsn1Error, IndexError, OverflowError, TypeError, ValueError) as exc:
        raise ProtocolError("Invalid BER at SNMP version component: %s" % exc)


def decode_message(substrate, **options):
    """Decode BER, reporting any malformed input as PyAsn1Error.

    On some malformed input the decoder fails with other exceptions.
    """
    try:
        return decoder.decode(substrate, **options)
    except (IndexError, OverflowError, TypeError, ValueError) as exc:
        raise PyAsn1Error(f"Malformed BER: {exc}") from exc
