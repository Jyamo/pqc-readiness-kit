"""Run the demo guide as written and compare its output with what it promises."""

import os
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
GUIDE = (ROOT / "docs/demo-guide.md").read_text(encoding="utf-8")
PART = re.compile(
    r"^## (\d+\. .+?)\n.*?^\*\*Run:\*\*\n\n```bash\n(.+?)```"
    r".*?^\*\*Show:\*\*.*?^\*\*Expect:\*\*\n\n```text\n(.+?)```",
    re.MULTILINE | re.DOTALL,
)
PARTS = PART.findall(GUIDE)


def missing(expected: str, output: str) -> list[str]:
    """Expected lines that do not appear in the output, in order, one per line."""
    remaining, absent = iter(output.splitlines()), []
    for line in expected.splitlines():
        if not any(line in candidate for candidate in remaining):
            absent.append(line)
            remaining = iter(())
    return absent


def test_every_numbered_part_is_picked_up():
    assert len(PARTS) == len(re.findall(r"^## \d+\. ", GUIDE, re.MULTILINE)) > 0
    assert len(PARTS) == GUIDE.count("```bash") - 1  # all but the set-up


@pytest.mark.parametrize(
    ("expected", "absent"),
    [("a\nc", []), ("c\na", ["a"]), ("a\na", ["a"]), ("x\na", ["x", "a"])],
)
def test_comparison_notices_missing_and_misplaced_lines(expected, absent):
    assert missing(expected, "1 a\n2 b\n3 c") == absent


@pytest.fixture(scope="module")
def environment(openssl, tmp_path_factory):
    work = tmp_path_factory.mktemp("guide")
    return os.environ | {"OPENSSL35": str(openssl), "PYTHONPATH": "src", "WORK": str(work)}


@pytest.mark.tls
def test_guide_works_as_written(environment):
    """One test, because later parts use files made by the first."""
    for title, commands, expected in PARTS:
        result = subprocess.run(
            ["bash", "-euo", "pipefail", "-c", commands],
            cwd=ROOT,
            env=environment,
            capture_output=True,
            text=True,
            timeout=100,
            check=False,
        )
        output = result.stdout + result.stderr
        assert result.returncode == 0, f"{title}\n{output}"
        assert not missing(expected, output), f"{title}\n{output}"
