"""Every rule is shown failing on a bad example, then passing on this repository."""

from pathlib import Path

import pytest
import repo_policy

ROOT = Path(__file__).parent.parent
SHA = "a" * 40
GOOD = f"""\
permissions: {{}}
jobs:
  build:
    permissions:
      contents: read
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@{SHA} # v1.2.3
        with:
          persist-credentials: false
      - run: pip install --require-hashes -r requirements/dev.txt
"""
CI = """\
jobs:
  test:
    steps: [{run: "true"}]
  gate:
    if: always()
    needs: [test]
    steps: [{run: "true"}]
"""
RULESET = {
    "rules": [
        {
            "type": "required_status_checks",
            "parameters": {"required_status_checks": [{"context": "gate"}]},
        }
    ]
}


def test_this_repository_follows_its_own_rules():
    assert repo_policy.check_repository(ROOT) == []


def test_good_workflow_passes():
    assert repo_policy.check_workflow("ci.yml", GOOD) == []


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        (f"@{SHA} # v1.2.3", "@v1", "not pinned"),
        (f"@{SHA} # v1.2.3", f"@{SHA[:12]} # v1.2.3", "not pinned"),
        (" # v1.2.3", "", "no '# vX.Y.Z' comment"),
        ("permissions: {}\n", "", "top-level permissions"),
        ("permissions: {}\n", "permissions: write-all\n", "top-level permissions"),
        ("    permissions:\n      contents: read\n", "", "must list its permissions"),
        ("contents: read", "contents: write", "contents: write"),
        ("    timeout-minutes: 5\n", "", "no timeout"),
        ("persist-credentials: false", "persist-credentials: true", "keeps credentials"),
        ("        with:\n          persist-credentials: false\n", "", "keeps credentials"),
        (" --require-hashes", "", "without --require-hashes"),
    ],
)
def test_bad_workflow_is_reported(old, new, message):
    assert old in GOOD
    found = repo_policy.check_workflow("ci.yml", GOOD.replace(old, new))
    assert any(message in problem for problem in found), found


def test_good_gate_passes():
    assert repo_policy.check_gate(CI, RULESET) == []


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("    if: always()\n", "", "always()"),
        ("needs: [test]", "needs: []", "does not wait for"),
        ("  test:\n", "  test:\n    if: false\n", "conditional"),
        ("  test:\n", "  test:\n    continue-on-error: true\n", "hides failures"),
        ("  gate:\n", "  gate:\n    name: renamed\n", "require only the gate"),
    ],
)
def test_weakened_gate_is_reported(old, new, message):
    found = repo_policy.check_gate(CI.replace(old, new, 1), RULESET)
    assert any(message in problem for problem in found), found


@pytest.mark.parametrize("cooldown", ["", "    cooldown: {default-days: 3}\n"])
def test_short_or_missing_cooldown_is_reported(cooldown):
    assert repo_policy.check_dependabot("updates:\n  - package-ecosystem: pip\n" + cooldown)


@pytest.mark.parametrize("line", ["pytest", "pytest==9.2.0", "pytest>=9 --hash=sha256:" + "a" * 64])
def test_requirement_without_exact_version_and_hash_is_reported(line):
    assert repo_policy.check_requirements("dev.txt", line + "\n")


@pytest.mark.parametrize("text", ["See #12.", "See PR 3.", "https://github.com/o/r/pull/9"])
def test_pull_request_reference_is_reported(tmp_path, text):
    page = tmp_path / "page.md"
    page.write_text(text, encoding="utf-8")
    assert repo_policy.check_markdown(page, tmp_path)


def test_broken_link_is_reported_and_good_links_pass(tmp_path):
    page = tmp_path / "page.md"
    page.write_text(
        "# Top\n[self](page.md) [web](https://example.com) [top](#top)", encoding="utf-8"
    )
    assert repo_policy.check_markdown(page, tmp_path) == []
    page.write_text("[gone](missing.md)", encoding="utf-8")
    assert repo_policy.check_markdown(page, tmp_path)


def test_missing_heading_and_badge_link_are_reported(tmp_path):
    page = tmp_path / "page.md"
    page.write_text("## What is tested\n[a](#what-is-tested) [b](page.md#gone)", encoding="utf-8")
    assert repo_policy.check_markdown(page, tmp_path) == ["page.md: no heading for page.md#gone"]
    page.write_text("[![badge](https://example.com/b.svg)](missing.md)", encoding="utf-8")
    assert repo_policy.check_markdown(page, tmp_path)


SOURCES = "| ID | Title |\n|---|---|\n| FIPS 203 | A |\n| CSWP 39-upd1 | B |\n"


@pytest.mark.parametrize("text", ["FIPS 204", "CSWP 39 says", "SP 800-57", "RFC 1", "CNSA 2.0"])
def test_unlisted_standard_is_reported(text):
    assert repo_policy.check_citations("page.md", text, SOURCES)


def test_listed_standard_passes():
    assert repo_policy.check_citations("page.md", "FIPS 203, CSWP 39-upd1", SOURCES) == []


@pytest.mark.parametrize(
    ("row", "ok"),
    [
        ("| K1 | t | r | Tested | [x](../tests/x.py) |", True),
        ("| K1 | t | r | Planned | None yet |", True),
        ("| K1 | t | r | Tested | None yet |", False),
        ("| K1 | t | r | Tested | [adr](adr/0001.md) |", False),
        ("| K1 | t | r | Planned | [x](../tests/x.py) |", False),
        ("| K1 | t | r | Mostly | None yet |", False),
        ("no table", False),
    ],
)
def test_threat_states_must_match_their_evidence(row, ok):
    assert (repo_policy.check_threat_model(row) == []) is ok


ANSWER = "No. It does not.\nSee [NIST](https://csrc.nist.gov/x).\n\n"


@pytest.mark.parametrize(
    ("questions", "problem"),
    [
        (f"**Is it?**\n{ANSWER}", None),
        (f"**Is it?**\n{ANSWER}" * 6, "6 questions"),
        ("", "0 questions"),
        ("**Is it?**\nNot by\n[NIST](https://csrc.nist.gov/x).\n", "1 sentences"),
        ("**Is it?**\nNo. One. Two. Three.\n[T](tests/t.py)\n", "4 sentences"),
        ("**Is it?**\nNo. It is not.\n", "links to no primary source"),
        ("**Is it?**\nNo. See\n[a blog](https://example.org/).\nIt is not.\n", "links to no"),
    ],
)
def test_common_questions_are_few_short_and_sourced(questions, problem):
    found = repo_policy.check_questions(f"## Common questions\n\n{questions}\n## Next\n")
    assert (problem is None and not found) or problem in " ".join(found)
