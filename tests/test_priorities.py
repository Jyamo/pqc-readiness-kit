"""Each ranking rule in docs/prioritisation.md, tested on its own."""

from datetime import date
from pathlib import Path

import priorities_example
import pytest

from pqc_readiness import __main__ as cli
from pqc_readiness.model import KEY_ESTABLISHMENT, SIGNATURE, UNKNOWN, Finding
from pqc_readiness.priorities import System, SystemsError, load_systems, prioritise, render
from pqc_readiness.scan import Scan

TODAY = date(2026, 12, 31)
EXAMPLE = Path(__file__).resolve().parent.parent / "examples/systems.toml"


def system(name="a", **changes) -> System:
    values = {
        "paths": (f"{name}/",),
        "secret_years": 1,
        "trust_years": 1,
        "migration_years": 1,
        "internet_facing": False,
        "high_value": False,
    }
    return System(name=name, **{**values, **changes})


def finding(algorithm, use=KEY_ESTABLISHMENT, folder="a", line=1, **changes) -> Finding:
    kind = changes.pop("kind", "source")
    return Finding(f"{folder}/file", line, kind, algorithm, use, **changes)


def rank(findings, systems=None, year=2035):
    return prioritise(Scan(findings=findings), systems or [system()], year, TODAY)


def level(algorithm, use=KEY_ESTABLISHMENT, year=2035, kind="source", **changes) -> str:
    result = rank([finding(algorithm, use, kind=kind)], [system(**changes)], year)
    return (result.secrecy + result.trust)[0].level


# Now


def test_disallowed_algorithm_is_now():
    assert level("RSA", kind="config") == "Now"
    assert level("DSA-2048", SIGNATURE) == "Now"


def test_secrecy_that_outlives_the_scenario_is_now():
    """2027 + 1 year to move + 7 years of secrecy reaches the end of 2034."""
    assert level("RSA-3072", secret_years=6.9) == "Plan"
    assert level("RSA-3072", secret_years=7.1) == "Now"


def test_migration_time_counts_towards_the_same_limit():
    assert level("RSA-3072", secret_years=3, migration_years=4.9) == "Plan"
    assert level("RSA-3072", secret_years=3, migration_years=5.1) == "Now"


def test_each_use_has_its_own_lifetime():
    assert level("RSA-3072", KEY_ESTABLISHMENT, trust_years=50) == "Plan"
    assert level("RSA-3072", SIGNATURE, secret_years=50) == "Plan"
    assert level("RSA-3072", SIGNATURE, trust_years=50) == "Now"


def test_the_scenario_year_changes_the_result():
    assert level("RSA-3072", secret_years=5, year=2040) == "Plan"
    assert level("RSA-3072", secret_years=5, year=2030) == "Now"


# Next


def test_deprecated_algorithm_is_next():
    assert level("EC-P-256") == "Next"
    assert level("X25519") == "Next"


def test_move_that_ends_after_the_last_day_is_next():
    assert level("RSA-3072", SIGNATURE, year=2060, migration_years=5.9) == "Plan"
    assert level("RSA-3072", SIGNATURE, year=2060, migration_years=6.1) == "Next"


def test_unlisted_algorithm_is_next():
    assert level("EC-secp256k1", SIGNATURE) == "Next"


# Order


def order(findings, systems) -> list[str]:
    return [item.system.name for item in rank(findings, systems).secrecy]


@pytest.mark.parametrize(
    "first",
    [{"internet_facing": True}, {"high_value": True}, {"secret_years": 2}],
)
def test_order_inside_a_level(first):
    systems = [system("a"), system("b", **first)]
    findings = [finding("EC-P-256", folder=name) for name in "ab"]
    assert order(findings, systems) == ["b", "a"]


def test_algorithm_comes_before_exposure_and_exposure_before_value():
    systems = [
        system("value", high_value=True, secret_years=50),
        system("exposed", internet_facing=True, secret_years=50),
        system("broken", secret_years=50),
    ]
    findings = [
        finding("EC-P-384", folder="value"),
        finding("EC-P-384", folder="exposed"),
        finding("RSA", folder="broken", kind="config"),
    ]
    assert order(findings, systems) == ["broken", "exposed", "value"]


# What is listed, and what is not


def test_nothing_vulnerable_is_dropped():
    known, unnamed = finding("RSA-2048"), finding(None, UNKNOWN)
    lost = finding("RSA-2048", folder="elsewhere")
    result = rank([known, unnamed, lost])
    assert [item.places for item in result.secrecy] == [["a/file:1"]]
    assert result.unidentified == [unnamed]
    assert result.no_system == [lost]


def test_post_quantum_hybrid_and_symmetric_algorithms_are_not_ranked():
    names = ["X25519MLKEM768", "ML-KEM-768", "ML-DSA-65", "AES-256-GCM"]
    result = rank([finding(name) for name in names])
    assert (result.secrecy, result.trust, result.no_system) == ([], [], [])


def test_unknown_use_is_treated_as_the_more_urgent_one_and_says_so():
    (item,) = rank([finding("RSA-2048", UNKNOWN)]).secrecy
    assert "treated as key establishment" in item.reasons[-1]
    (item,) = rank([finding("RSA-2048", UNKNOWN)], [system(secret_years=0)]).trust
    assert "treated as a signature" in item.reasons[-1]


def test_same_algorithm_in_one_system_is_one_row():
    (item,) = rank([finding("RSA-2048", line=n, confidence="low") for n in (1, 2)]).secrecy
    assert item.places == ["a/file:1", "a/file:2"]
    assert item.low_confidence


def test_longest_folder_wins():
    systems = [system("all", paths=("a/",)), system("part", paths=("a/b/",))]
    assert order([finding("EC-P-256", folder="a/b")], systems) == ["part"]


def test_report_shows_the_scenario_the_unknowns_and_the_limits():
    scan = Scan(findings=[finding(None, UNKNOWN, detail="odd | thing")], no_detector=["x.bin"])
    text = render(prioritise(scan, [system()], 2035, TODAY), scan, 2035, TODAY)
    assert "not a forecast" in text
    assert "odd \\| thing" in text
    assert "could not read 1 other files" in text


# Input


GOOD = EXAMPLE.read_text(encoding="utf-8").split("[[system]]")[1]


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("secret_years = 3\n", "", "exactly"),
        ("secret_years = 3", "secret_years = -1", "0 to 200"),
        ("secret_years = 3", "secret_years = true", "0 to 200"),
        ("secret_years = 3", "secret_years = nan", "0 to 200"),
        ("high_value = true", 'high_value = "no"', "true or false"),
        ('paths = ["web/"]', 'paths = ["web"]', "folder"),
        ('paths = ["web/"]', 'paths = ["web/", "web/"]', "used twice"),
        ('name = "Public shop"', "name = ", "Invalid value"),
        ("high_value = true", "high_value = true\nscore = 5", "exactly"),
    ],
)
def test_bad_description_is_refused(tmp_path, old, new, message):
    assert old in GOOD
    path = tmp_path / "systems.toml"
    path.write_text("[[system]]" + GOOD.replace(old, new), encoding="utf-8")
    with pytest.raises(SystemsError, match=message):
        load_systems(path)


def test_scenario_year_is_required_and_must_be_ahead(tmp_path, capsys):
    arguments = ["prioritise", str(tmp_path), "--systems", str(EXAMPLE)]
    with pytest.raises(SystemExit):
        cli.main(arguments)
    assert "--scenario-year" in capsys.readouterr().err
    assert cli.main([*arguments, "--scenario-year", "2020"]) == 2
    assert "future" in capsys.readouterr().err
    assert cli.main([*arguments, "--scenario-year", "2035", "--today", "2026-12-31"]) == 0


# The published example


def test_published_example_is_current():
    assert priorities_example.main(check=True) == 0


def test_every_example_folder_exists_and_the_static_rsa_archive_comes_first():
    estate = EXAMPLE.parent.parent / "estate"
    systems = load_systems(EXAMPLE)
    folders = {path.name + "/" for path in estate.iterdir() if path.is_dir()}
    assert {p for s in systems for p in s.paths} <= folders | {"batch/"}
    text = priorities_example.page()
    first = next(line for line in text.splitlines() if line.startswith("| 1 |"))
    assert "archive/nginx.conf:10" in first
    assert "no system described\n\nNone." in text
