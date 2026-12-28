"""The network is replaced by fixed answers here; CI's links job uses the real one."""

from pathlib import Path

import check_links
import pytest

ROOT = Path(__file__).parent.parent
PAGE = "<title>FIPS 1</title> <p>A Good\n Title</p> <p>Date Published: May 1, 2030</p>"
ROW = ["FIPS 1", "A Good Title", "May 1, 2030", "[CSRC](https://example.com/fips1)"]


def answer(status: int, body: str = ""):
    return lambda url: (status, body)


@pytest.mark.parametrize(
    ("status", "state"),
    [
        (200, "ok"),
        (404, "broken"),
        (410, "broken"),
        (403, "could not check"),
        (429, "could not check"),
        (500, "could not check"),
        (0, "could not check"),
    ],
)
def test_link_state_follows_the_answer(status, state):
    assert check_links.check_link("https://example.com", answer(status))[0] == state


def test_missing_anchor_is_broken():
    get = answer(200, '<h2 id="here">x</h2><h2 id="user-content-readme">y</h2>')
    assert check_links.check_link("https://example.com#here", get)[0] == "ok"
    assert check_links.check_link("https://example.com#readme", get)[0] == "ok"
    assert check_links.check_link("https://example.com#gone", get)[0] == "broken"


def test_links_to_this_private_repository_are_never_reported_as_ok():
    url = "https://github.com/Jyamo/pqc-readiness-kit/security/advisories/new"
    assert check_links.check_link(url, answer(200))[0] == "could not check"


def test_current_source_passes():
    assert check_links.check_source(ROW, answer(200, PAGE))[0] == "ok"


@pytest.mark.parametrize(
    ("status", "body", "state"),
    [
        (200, PAGE.replace("2030", "2031"), "broken"),
        (200, PAGE.replace("Good", "New"), "broken"),
        (200, PAGE + '<div id="pub-withdrawn-message">', "broken"),
        (404, "", "broken"),
        (503, "", "could not check"),
    ],
)
def test_outdated_source_is_reported(status, body, state):
    assert check_links.check_source(ROW, answer(status, body))[0] == state


@pytest.mark.parametrize(
    ("states", "code"),
    [
        (["ok", "could not check"], 0),
        (["ok", "broken"], 1),
        (["could not check"], 1),
        ([], 1),
    ],
)
def test_exit_code(states, code):
    assert check_links.exit_code([(state, "") for state in states]) == code


def test_every_source_row_is_read():
    text = (ROOT / "docs/sources.md").read_text(encoding="utf-8")
    rows = check_links.source_rows(text)
    assert [row[0] for row in rows][:2] == ["FIPS 203", "FIPS 204"]
    assert all(len(row) == 4 for row in rows)
