"""NIST's statuses and dates, and the check that they are still current."""

import copy
import json
from datetime import date

import nist_schedule
import pytest

from pqc_readiness import algorithms
from pqc_readiness.model import KEY_ESTABLISHMENT, SIGNATURE, Finding
from pqc_readiness.schedule import ROWS, status


def on(day: str, algorithm: str, use: str = KEY_ESTABLISHMENT, kind: str = "source"):
    known = status(Finding("a", 1, kind, algorithm, use), use, date.fromisoformat(day))
    return known.today, str(known.last_day)


@pytest.mark.parametrize(
    ("day", "algorithm", "use", "expected"),
    [
        ("2026-12-31", "EC-P-256", KEY_ESTABLISHMENT, ("deprecated", "2027-12-31")),
        ("2027-12-31", "EC-P-256", SIGNATURE, ("deprecated", "2027-12-31")),
        ("2028-01-01", "EC-P-256", SIGNATURE, ("disallowed", "2027-12-31")),
        ("2026-12-31", "Ed25519", SIGNATURE, ("deprecated", "2027-12-31")),
        ("2028-12-31", "RSA-3072", SIGNATURE, ("acceptable", "2032-12-31")),
        ("2029-01-01", "RSA-3072", SIGNATURE, ("deprecated", "2032-12-31")),
        ("2033-01-01", "EC-P-384", KEY_ESTABLISHMENT, ("disallowed", "2032-12-31")),
        ("2026-12-31", "RSA-1024", SIGNATURE, ("disallowed", "None")),
        ("2026-12-31", "FFDH-1024", KEY_ESTABLISHMENT, ("disallowed", "None")),
        ("2026-12-31", "FFDH-2048", KEY_ESTABLISHMENT, ("acceptable", "2032-12-31")),
        ("2026-12-31", "DSA-2048", SIGNATURE, ("disallowed", "None")),
        ("2026-12-31", "EC-secp256k1", SIGNATURE, ("not listed", "None")),
    ],
)
def test_status_and_last_day(day, algorithm, use, expected):
    assert on(day, algorithm, use) == expected


def test_static_rsa_in_tls_is_not_confused_with_oaep():
    assert on("2026-12-31", "RSA", kind="config")[0] == "disallowed"
    assert on("2026-12-31", "RSA", kind="endpoint")[0] == "disallowed"
    assert on("2026-12-31", "RSA-3072", kind="source")[0] == "acceptable"


@pytest.mark.parametrize("algorithm", ["RSA", "EC", "FFDH", "X25519", "X448"])
def test_assumptions_are_stated(algorithm):
    finding = Finding("a", 1, "source", algorithm, KEY_ESTABLISHMENT)
    assert status(finding, KEY_ESTABLISHMENT, date(2026, 12, 31)).note


def test_every_vulnerable_name_in_the_tables_has_a_row():
    tables = (
        (algorithms.TLS_GROUPS, KEY_ESTABLISHMENT),
        (algorithms.SSH_KEY_EXCHANGE, KEY_ESTABLISHMENT),
        (algorithms.SSH_HOST_KEYS, SIGNATURE),
    )
    names = {(name, use) for table, use in tables for name in table.values()}
    vulnerable = {(n, u) for n, u in names if algorithms.is_quantum_vulnerable(n)}
    assert len(vulnerable) > 10
    assert not [n for n, u in vulnerable if on("2026-12-31", n, u)[0] == "not listed"]


# The check against NIST's file

TIMELINE = [{"status": "acceptable", "until": "2030-12-31"}]


def nist_file() -> dict:
    """A stand-in for NIST's file, built so that it gives the kit's extract."""
    records = {}
    for name, (record, use, parameters) in nist_schedule.ROWS.items():
        entry = {"uses": [use], "timeline": copy.deepcopy(ROWS[name])}
        if parameters:
            entry["parameters"] = {key: [value] for key, value in parameters.items()}
        records.setdefault(record, []).append(entry)
    return {"records": [{"id": key, "status": value} for key, value in records.items()]}


def answer(data: dict, status_code: int = 200):
    return lambda url: (status_code, json.dumps(data))


def test_matching_schedule_passes():
    assert nist_schedule.main(check=True, get=answer(nist_file())) == 0


def test_changed_date_fails(capsys):
    data = nist_file()
    entry = next(r for r in data["records"] if r["id"] == "ecdsa")["status"][0]
    entry["timeline"][0]["until"] = "2027-06-30"
    assert nist_schedule.main(check=True, get=answer(data)) == 1
    assert "changed" in capsys.readouterr().out


@pytest.mark.parametrize("reply", [(0, "no answer"), (503, "")])
def test_no_answer_is_said_and_not_passed_off_as_ok(capsys, reply):
    assert nist_schedule.main(check=True, get=lambda url: reply) == 0
    output = capsys.readouterr().out
    assert "could not check" in output
    assert "ok" not in output


def test_a_row_must_match_exactly_once():
    entry = {"uses": ["sign"], "timeline": TIMELINE, "parameters": {"modulus_bits": {"gte": 2048}}}
    data = {"records": [{"id": "x", "status": [entry]}]}
    assert nist_schedule.look_up(data, "x", "sign", {"modulus_bits": 2048}) == TIMELINE
    with pytest.raises(ValueError, match="0 rows"):
        nist_schedule.look_up(data, "x", "sign", {"modulus_bits": 1024})
    data["records"][0]["status"].append(entry)
    with pytest.raises(ValueError, match="2 rows"):
        nist_schedule.look_up(data, "x", "sign", {"modulus_bits": 2048})
