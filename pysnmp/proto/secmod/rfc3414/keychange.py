#
# This file is part of pysnmp software.
#
# Copyright (c) 2026, LeXtudio Inc. <support@lextudio.com>
# License: https://www.pysnmp.com/pysnmp/license.html
#
"""Changing USM keys over SNMP (the KeyChange textual convention of RFC 3414)."""

from hashlib import md5, sha1

from pysnmp.proto.secmod.rfc3414.auth import hmacmd5, hmacsha
from pysnmp.proto.secmod.rfc7860.auth import hmacsha2

HASH_ALGORITHMS = {
    hmacmd5.HmacMd5.SERVICE_ID: md5,
    hmacsha.HmacSha.SERVICE_ID: sha1,
    **hmacsha2.HmacSha2.HASH_ALGORITHM,
}


def apply_key_change(hashFunc, oldKey: bytes, value: bytes) -> bytes:
    """Return the new key a KeyChange value stands for.

    The value is a random component followed by a delta component, each as long
    as the key. Raises ValueError if the length is wrong.
    """
    size = len(oldKey)
    if not size or len(value) != 2 * size:
        raise ValueError(f"KeyChange value must have {2 * size} octets")
    random, delta = value[:size], value[size:]
    newKey = b""
    temp = oldKey
    while len(newKey) < size:
        temp = hashFunc(temp + random).digest()
        part = delta[len(newKey) : len(newKey) + len(temp)]
        newKey += bytes(a ^ b for a, b in zip(temp, part))
    return newKey


def is_requested_by(snmpEngine, securityName) -> bool:
    """Tell whether the request being processed came from this USM user."""
    try:
        request = snmpEngine.observer.get_execution_context(
            "rfc3412.receiveMessage:request"
        )
        # Community names may map to the same security name
        return request["securityModel"] == 3 and str(request["securityName"]) == str(
            securityName
        )
    except Exception:
        return False
