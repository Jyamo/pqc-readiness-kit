"""The crosswalk and playbook checks, on made-up documents. No network is needed."""

from pathlib import Path

import crosswalk
import pytest
from repo_policy import check_crosswalk, check_playbook

ROOT = Path(__file__).resolve().parent.parent
DOCUMENT = "1. Introduction 3.1. Use Cases 3.1.3. Network Security Protocols see 13.2 Other"
DRAFT = (
    "Cryptographic Data Collection Tools Sensors that scan. "
    "Supports (precedes) ID.AM- 02: Inventories of software. "  # split over two lines in the PDF
    "Is supported by (example of) ID.RA-05: Threats. "
    "Cryptographic Analytics Tools Products that review. Cryptographic analytics tools help. "
    "Supports (example of) ID.RA-01: Vulnerabilities."
)


@pytest.mark.parametrize(
    ("number", "title", "expected"),
    [
        ("3.1.3", "Network Security Protocols", True),
        ("3.1.3", "Network Protocols", False),
        ("3.1.4", "", False),
        ("3.1", "", True),
        ("3.2", "", False),  # 13.2 is another section
    ],
)
def test_section_lookup(number, title, expected):
    assert crosswalk.has_section(DOCUMENT, number, title) is expected


@pytest.mark.parametrize(
    ("tool", "control", "expected"),
    [
        ("Cryptographic Data Collection Tools", "ID.AM-02", True),
        ("Cryptographic Analytics Tools", "ID.RA-01", True),
        ("Cryptographic Analytics Tools", "ID.AM-02", False),  # belongs to another tool
        ("Cryptographic Data Collection Tools", "ID.RA-05", False),  # the other direction
    ],
)
def test_mapping_lookup(tool, control, expected):
    assert crosswalk.supports(DRAFT, tool, control) is expected


def test_unreachable_documents_are_not_reported_as_ok(capsys):
    assert crosswalk.main(ROOT, lambda url: (0, b"")) == 1
    output = capsys.readouterr().out
    assert "could not check" in output
    assert "ok " not in output


def test_a_broken_pdf_is_not_reported_as_ok():
    assert crosswalk.read("https://example.org/a.pdf", lambda url: (200, b"not a pdf")) is None


def test_wrong_section_fails_the_run():
    assert crosswalk.main(ROOT, lambda url: (200, b"nothing here")) == 1


def test_citations_in_other_pages_are_checked_too():
    claimed = {(source, claim) for source, claim, _ in crosswalk.claims(ROOT)}
    assert ("RFC 10024", "section 6") in claimed  # docs/playbook.md
    assert ("IR 8547", "3.1.3 Network Security Protocols") in claimed


GUIDANCE = "| Source | Section | Does | State | Evidence |\n|---|---|---|---|---|\n"
FRAMEWORKS = (
    "\n## Security frameworks\n| Part | Tool | CSF | SP | Evidence |\n|---|---|---|---|---|\n"
)
TEST_LINK = "[t](../tests/t.py)"


@pytest.mark.parametrize(
    ("row", "problem"),
    [
        (f"| A | 1 | x | Tested | {TEST_LINK} |", None),
        ("| A | 1 | x | Not tested | None |", None),
        ("| A | 1 | x | Tested | None |", "does not match"),
        (f"| A | 1 | x | Not covered | {TEST_LINK} |", "does not match"),
        ("| A | 1 | x | Compliant | None |", "unknown state"),
        ("", "no rows"),
    ],
)
def test_crosswalk_rows_link_to_a_test_or_say_not_tested(row, problem):
    found = check_crosswalk(GUIDANCE + row + FRAMEWORKS)
    assert (problem is None and not found) or problem in found[0]


def test_framework_rows_need_a_test():
    assert (
        "links to no test"
        in check_crosswalk(
            GUIDANCE
            + f"| A | 1 | x | Tested | {TEST_LINK} |"
            + FRAMEWORKS
            + "| P | T | C | S | None |"
        )[0]
    )


STEP = """## Step 1: X

- **Do:** a
- **Go on when:** b
- **Roll back:** c
- **Evidence:** {}

## End
"""


def test_playbook_steps_are_complete():
    assert not check_playbook(STEP.format("Not tested. A process."))
    assert not check_playbook(STEP.format("[t](t.py)"))
    assert "has no evidence" in check_playbook(STEP.format("Trust us."))[0]
    missing = STEP.format("[t](t.py)").replace("- **Roll back:** c\n", "")
    assert check_playbook(missing) == ["playbook: Step 1 does not say 'Roll back'"]
    assert check_playbook("## Other\n") == ["playbook: no steps found"]
