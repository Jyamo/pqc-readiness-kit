"""NIST's transition status and dates for the algorithms the scanner reports.

The data comes from nist_schedule.json, which tools/nist_schedule.py extracts
from NIST's own file. When a finding lacks a detail, such as the key size, the
most favourable row is used and the result says so.
"""

import json
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path

from .model import KEY_ESTABLISHMENT, Finding

ROWS = json.loads(Path(__file__).with_name("nist_schedule.json").read_text(encoding="utf-8"))[
    "rows"
]
DISALLOWED, DEPRECATED, ACCEPTABLE = "disallowed", "deprecated", "acceptable"
NOT_LISTED = "not listed"


@dataclass(frozen=True)
class Status:
    today: str
    last_day: date | None  # the last day of new use, or None if there is no such day
    note: str = ""


def row_name(finding: Finding, use: str) -> tuple[str, str]:
    """Choose the row for a finding, and say what had to be assumed."""
    family, _, size = finding.algorithm.partition("-")
    if family == "RSA" and use == KEY_ESTABLISHMENT and finding.kind in {"config", "endpoint"}:
        # TLS key exchange with a static RSA key always uses this old padding.
        return f"{use}/RSA-PKCS1v1.5", "No forward secrecy: one broken key opens all past traffic"
    if family in {"RSA", "FFDH"}:
        if size and int(size) < 2048:
            return f"{use}/{family}-small", ""
        name = "RSA-OAEP" if family == "RSA" and use == KEY_ESTABLISHMENT else family
        group = "a safe-prime group of " if family == "FFDH" else ""
        return f"{use}/{name}", "" if size else f"Size not known, {group}2048 bits or more assumed"
    if finding.algorithm == "EC":
        return f"{use}/EC-P-384", "Curve not known, P-384 or larger assumed"
    if family in {"X25519", "X448"}:
        like = "P-256" if family == "X25519" else "P-384"
        return f"{use}/EC-{like}", f"NIST's data does not name {family}. Treated like {like}"
    if family == "DSA":
        return f"{use}/DSA", ""
    return f"{use}/{finding.algorithm}", ""


def status(finding: Finding, use: str, today: date) -> Status:
    name, note = row_name(finding, use)
    if name not in ROWS:
        return Status(NOT_LISTED, None, "Not in the kit's extract of NIST's schedule")
    now, last_day = DISALLOWED, None
    for phase in ROWS[name]:
        start = date.fromisoformat(phase.get("from", "0001-01-01"))
        end = date.fromisoformat(phase.get("until", "9999-12-31"))
        if start <= today <= end:
            now = phase["status"]
        if phase["status"] == DISALLOWED and start > date.min:
            last_day = start - timedelta(days=1)
    return Status(now, last_day, note)
