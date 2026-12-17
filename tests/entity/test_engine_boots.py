"""snmpEngineBoots must not start over, or recorded messages become valid again."""

import os
import stat

import pytest

from pysnmp.entity import boots
from pysnmp.entity.engine import SnmpEngine
from pysnmp.proto.rfc1902 import OctetString

ENGINE_ID = OctetString(hexValue="80001f8804626f6f7473")


@pytest.fixture
def dirs(tmp_path, monkeypatch):
    persistent, temporary = tmp_path / "persistent", tmp_path / "temporary"
    temporary.mkdir()
    monkeypatch.setenv(boots.ENVIRONMENT_VARIABLE, str(persistent))
    monkeypatch.setattr(boots.tempfile, "tempdir", str(temporary))
    monkeypatch.setattr(
        boots, "default_persistent_dir", lambda: str(tmp_path / "default")
    )
    return persistent, temporary


def _start(engine_id=ENGINE_ID):
    snmp_engine = SnmpEngine(engine_id)
    (engine_boots,) = snmp_engine.get_mib_builder().import_symbols(
        "__SNMP-FRAMEWORK-MIB", "snmpEngineBoots"
    )
    return int(engine_boots.syntax)


def _legacy_file(temporary):
    directory = temporary / "__pysnmp" / ENGINE_ID.prettyPrint()
    directory.mkdir(parents=True)
    return directory / "boots"


def test_boots_survive_a_wiped_temporary_directory(dirs):
    _, temporary = dirs
    first = _start()
    for path in temporary.iterdir():
        pytest.fail(f"{path} does not belong into the temporary directory")
    assert _start() == first + 1


def test_boots_continue_the_counter_of_earlier_versions(dirs):
    _, temporary = dirs
    _legacy_file(temporary).write_text("41")
    assert _start() == 42
    assert _start() == 43


@pytest.mark.skipif(not hasattr(os, "getuid"), reason="needs file ownership")
def test_boots_planted_by_another_user_are_ignored(dirs, monkeypatch):
    _, temporary = dirs
    _legacy_file(temporary).write_text("2147483646")
    uid = os.getuid()
    monkeypatch.setattr(os, "getuid", lambda: uid + 1)
    assert _start() < 10


def test_boots_latch_at_the_maximum(dirs):
    persistent, _ = dirs
    directory = persistent / ENGINE_ID.asOctets().hex()
    directory.mkdir(parents=True)
    (directory / "boots").write_text(str(boots.MAX_BOOTS))
    assert _start() == boots.MAX_BOOTS
    assert _start() == boots.MAX_BOOTS


@pytest.mark.parametrize("content", ["", "garbage", "-5", "99999999999"])
def test_damaged_file_is_replaced(dirs, content):
    persistent, _ = dirs
    first = _start()
    (persistent / ENGINE_ID.asOctets().hex() / "boots").write_text(content)
    assert _start() == first
    assert _start() == first + 1


def test_unusable_configured_directory_is_reported(dirs, tmp_path, monkeypatch):
    blocker = tmp_path / "file"
    blocker.write_text("")
    monkeypatch.setenv(boots.ENVIRONMENT_VARIABLE, str(blocker))
    with pytest.warns(RuntimeWarning, match=boots.ENVIRONMENT_VARIABLE):
        first = _start()
    # still counts, in the temporary directory
    with pytest.warns(RuntimeWarning):
        assert _start() == first + 1


@pytest.mark.skipif(os.name != "posix", reason="needs POSIX permissions")
def test_stored_files_are_private(dirs):
    persistent, _ = dirs
    _start()
    path = persistent / ENGINE_ID.asOctets().hex() / "boots"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_engine_id_cannot_leave_the_directory(dirs, tmp_path, monkeypatch):
    persistent, temporary = dirs
    engine_id = OctetString("../../../x")
    name = engine_id.asOctets().hex()
    _start(engine_id)
    assert [p.name for p in persistent.iterdir()] == [name]

    # nor when falling back to the temporary directory
    blocker = tmp_path / "file"
    blocker.write_text("")
    monkeypatch.setenv(boots.ENVIRONMENT_VARIABLE, str(blocker))
    with pytest.warns(RuntimeWarning):
        _start(engine_id)
    assert [p.name for p in (temporary / "__pysnmp").iterdir()] == [name]


def test_boots_do_not_go_back_when_a_directory_gets_configured(dirs, monkeypatch):
    persistent, _ = dirs
    monkeypatch.delenv(boots.ENVIRONMENT_VARIABLE)
    _start()
    last = _start()
    assert not persistent.exists()
    monkeypatch.setenv(boots.ENVIRONMENT_VARIABLE, str(persistent))
    assert _start() == last + 1
    assert persistent.exists()


@pytest.mark.parametrize(
    ("platform", "environment", "expected"),
    [
        ("linux", {"HOME": "/home/u"}, "/home/u/.local/state/pysnmp"),
        ("linux", {"HOME": "/home/u", "XDG_STATE_HOME": "/state"}, "/state/pysnmp"),
        (
            "linux",
            {"HOME": "/home/u", "XDG_STATE_HOME": "relative"},
            "/home/u/.local/state/pysnmp",
        ),
        (
            "darwin",
            {"HOME": "/Users/u"},
            "/Users/u/Library/Application Support/pysnmp",
        ),
    ],
)
@pytest.mark.skipif(os.name != "posix", reason="uses POSIX paths")
def test_default_directory(platform, environment, expected, monkeypatch):
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    for name, value in environment.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(boots.sys, "platform", platform)
    assert boots.default_persistent_dir() == expected


def test_no_home_directory(monkeypatch):
    monkeypatch.setattr(boots.sys, "platform", "linux")
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    monkeypatch.setattr(boots.os.path, "expanduser", lambda path: path)
    assert boots.default_persistent_dir() is None
