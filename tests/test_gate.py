import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

GATE = Path(__file__).parent.parent / "tools" / "gate.py"


def run_gate(needs: dict) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(GATE)],
        env={**os.environ, "NEEDS": json.dumps(needs)},
        capture_output=True,
        text=True,
        check=False,
    )


def test_green_when_every_job_succeeded():
    result = run_gate({"lint": {"result": "success"}, "test": {"result": "success"}})
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("bad", ["failure", "cancelled", "skipped", None])
def test_red_when_one_job_did_not_succeed(bad):
    result = run_gate({"lint": {"result": "success"}, "test": {"result": bad}})
    assert result.returncode == 1
    assert f"test: {bad}" in result.stdout


def test_red_when_there_is_nothing_to_check():
    assert run_gate({}).returncode == 1
