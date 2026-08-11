"""Test isolation for configuration.

Settings reads a `.env` file and `PANOPTICON_` environment variables, which is
what makes the application configurable. It also means a developer who has
followed the README and created a `.env` would see tests fail, because tests that
assert on defaults would pick up that file instead. The suite has to describe the
code, not the machine it happens to run on.

So every test runs with the ambient configuration removed.
"""

import pytest

from panopticon.config import Settings, get_settings


@pytest.fixture(autouse=True)
def isolated_settings(monkeypatch):
    for name in list(__import__("os").environ):
        if name.startswith("PANOPTICON_"):
            monkeypatch.delenv(name, raising=False)

    # Stop pydantic-settings reading a .env from the working directory.
    original = Settings.model_config.get("env_file")
    Settings.model_config["env_file"] = None
    get_settings.cache_clear()
    yield
    Settings.model_config["env_file"] = original
    get_settings.cache_clear()
