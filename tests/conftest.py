"""Fixtures shared by the tests that need live TLS."""

import os
from pathlib import Path

import pytest


@pytest.fixture(scope="session")
def openssl() -> Path:
    path = os.environ.get("OPENSSL35")
    if not path:
        if os.environ.get("CI"):
            pytest.fail("OPENSSL35 is not set, so the TLS probe cannot be tested")
        pytest.skip("set OPENSSL35 to an OpenSSL 3.5 or later program")
    return Path(path)
