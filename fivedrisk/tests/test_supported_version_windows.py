"""The isolated bootstrap accepts stable 0.9.x only.

The plugin launcher and the setup verifier windows are tested with fake environments in
test_plugin_hook_runtime.py and test_skill_setup.py; the TypeScript window in
clients/typescript/src/qa_m4.test.ts.
"""

from __future__ import annotations

import pytest

from fivedrisk import _bootstrap


class _FakeDistribution:
    def __init__(self, version: str) -> None:
        self.version = version

    def locate_file(self, name: str) -> str:
        return "/nonexistent/" + name


@pytest.mark.parametrize(("version", "accepted"), [
    ("0.7.9", False), ("0.8.2", False), ("0.9.0rc1", False), ("0.9.0", True),
    ("0.9.5", True), ("0.10.0", False), ("1.9.0", False),
])
def test_bootstrap_version_window(monkeypatch, version, accepted):
    monkeypatch.setattr(_bootstrap.metadata, "distribution", lambda name: _FakeDistribution(version))
    monkeypatch.setattr(_bootstrap, "__version__", version)
    with pytest.raises(RuntimeError) as err:
        _bootstrap._verified_distribution()   # an accepted version stops at the path check
    assert ("unsupported fivedrisk version" in str(err.value)) is not accepted
    if not accepted:
        assert "require stable >=0.9.0,<0.10.0" in str(err.value)
