#
# This file is part of pysnmp software.
#
# Copyright (c) 2026, LeXtudio Inc. <support@lextudio.com>
# License: https://www.pysnmp.com/pysnmp/license.html
#
"""Keeps snmpEngineBoots of an SNMP engine across restarts.

A counter that starts over lets recorded messages pass the USM time window
again, so it has to outlive reboots (:RFC:`3414#section-2.2`). The system
temporary directory, used by earlier versions, does not guarantee that.
"""

import os
import sys
import tempfile
import warnings

from pysnmp import debug

ENVIRONMENT_VARIABLE = "PYSNMP_PERSISTENT_DIR"
MAX_BOOTS = 2147483647


def default_persistent_dir() -> "str | None":
    """Return the per-user data directory, or None if there is no home."""
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or os.path.join(
            os.path.expanduser("~"), "AppData", "Local"
        )
    elif sys.platform == "darwin":
        base = os.path.join(os.path.expanduser("~"), "Library", "Application Support")
    else:
        base = os.environ.get("XDG_STATE_HOME", "")
        if not os.path.isabs(base):
            base = os.path.join(os.path.expanduser("~"), ".local", "state")

    return os.path.join(base, "pysnmp") if os.path.isabs(base) else None


def _read(path: str, own_only: bool = False) -> int:
    """Return the stored counter, or 0 if there is no usable one."""
    try:
        if not os.path.isfile(path):
            return 0
        with open(path) as f:
            if own_only and hasattr(os, "getuid"):
                # anyone may create files in the temporary directory
                if os.fstat(f.fileno()).st_uid != os.getuid():
                    return 0
            boots = int(f.read())
    except (OSError, ValueError):
        return 0
    return boots if 0 < boots <= MAX_BOOTS else 0


def _write(path: str, boots: int) -> None:
    """Replace the stored counter atomically."""
    directory = os.path.dirname(path)
    os.makedirs(directory, mode=0o700, exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=directory)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(str(boots))
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, path)
    except OSError:
        os.unlink(temporary)
        raise


def advance(engine_id, boots: int) -> int:
    """Count one more start of the engine and return the new value.

    *boots* is the value to start from if none has been stored yet.
    """
    name = engine_id.asOctets().hex()
    configured = os.environ.get(ENVIRONMENT_VARIABLE)
    default = default_persistent_dir()

    # The default directory is read even if another one is configured, so that
    # the counter does not go back when the setting is introduced
    for directory in (configured, default):
        if directory:
            boots = max(boots, _read(os.path.join(directory, name, "boots")))

    paths = []
    if configured or default:
        paths.append(os.path.join(configured or default, name, "boots"))

    # The last resort if there is no other place
    try:
        temporary = os.path.join(tempfile.gettempdir(), "__pysnmp")
    except OSError:
        pass
    else:
        paths.append(os.path.join(temporary, name, "boots"))
        # Earlier versions used the printable engine ID. Continue their counter,
        # or else peers would take this engine for a replay
        for directory in (name, engine_id.prettyPrint()):
            path = os.path.join(temporary, directory, "boots")
            boots = max(boots, _read(path, own_only=True))

    # the counter latches at its maximum
    boots = min(boots + 1, MAX_BOOTS)

    for path in paths:
        try:
            _write(path, boots)
        except OSError as exc:
            debug.logger & debug.FLAG_APP and debug.logger(
                f"SnmpEngine: could not store SNMP Engine Boots: {exc}"
            )
            if configured and path == paths[0]:
                warnings.warn(
                    f"cannot store SNMP engine boots in {ENVIRONMENT_VARIABLE}: {exc}",
                    RuntimeWarning,
                    stacklevel=3,
                )
        else:
            debug.logger & debug.FLAG_APP and debug.logger(
                f"SnmpEngine: stored SNMP Engine Boots {boots} in {path}"
            )
            break

    return boots
