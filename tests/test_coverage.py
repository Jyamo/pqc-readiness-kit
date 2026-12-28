"""The scanner must match the ground truth exactly, and the comparison must be able to fail."""

import copy
import dataclasses

import coverage_report
import prepare_estate
import pytest

from pqc_readiness.scan import scan

TRUTH = coverage_report.load_truth()


@pytest.fixture(scope="module")
def result(tmp_path_factory):
    return scan(prepare_estate.prepare(tmp_path_factory.mktemp("coverage") / "estate"))


def test_scan_matches_the_ground_truth_exactly(result):
    missing, extra = coverage_report.differences(result, TRUTH)
    assert (missing, extra) == (set(), set())


def test_decoys_are_ignored(result):
    for decoy in TRUTH["decoys"]:
        lines = {f.line for f in result.findings if f.file == decoy["file"]}
        assert not lines or decoy["line"] not in lines, decoy["id"]


def test_published_page_is_current():
    assert coverage_report.main(check=True) == 0


@pytest.mark.parametrize("plant", [p["id"] for p in TRUTH["plants"] if p["expect"] != "missed"])
def test_every_plant_matters(result, plant):
    """Take one plant's findings away: the comparison must notice."""
    entry = next(p for p in TRUTH["plants"] if p["id"] == plant)
    algorithms = (
        entry.get("reported", entry["algorithms"]) if entry["expect"] == "found" else [None]
    )
    kept = [
        f
        for f in result.findings
        if not (
            f.file == entry["file"]
            and entry.get("line", f.line) == f.line
            and f.algorithm in algorithms
        )
    ]
    assert len(kept) < len(result.findings)
    missing, _ = coverage_report.differences(dataclasses.replace(result, findings=kept), TRUTH)
    assert missing


def test_finding_a_planted_miss_is_noticed(result):
    """If the scanner learns something new, the ground truth and page must follow."""
    found = dataclasses.replace(result.findings[0], file="batch/tokens.pyc", line=None)
    more = dataclasses.replace(result, findings=[*result.findings, found])
    assert coverage_report.differences(more, TRUTH)[1]


@pytest.mark.parametrize(
    "change", [{"use": "hash"}, {"confidence": "low"}, {"kind": "other"}, {"algorithm": "RSA-1024"}]
)
def test_wrong_details_are_noticed(result, change):
    findings = copy.copy(result.findings)
    position = next(i for i, f in enumerate(findings) if f.file == "archive/backup.py")
    findings[position] = dataclasses.replace(findings[position], **change)
    missing, extra = coverage_report.differences(
        dataclasses.replace(result, findings=findings), TRUTH
    )
    assert missing and extra
