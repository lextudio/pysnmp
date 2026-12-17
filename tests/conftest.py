"""Shared test configuration."""

import pytest

from pysnmp.entity import boots


@pytest.fixture(scope="session", autouse=True)
def _persistent_dir(tmp_path_factory):
    """Keep the tests from storing engine boots in the user's home directory."""
    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setenv(
            boots.ENVIRONMENT_VARIABLE, str(tmp_path_factory.mktemp("persistent"))
        )
        yield
