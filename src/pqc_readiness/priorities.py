"""Rank findings by explicit rules. There is no score.

The user describes each system and names the scenario to plan for. The kit never
supplies a year for a quantum computer.
"""

import tomllib
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path

from .algorithms import is_quantum_vulnerable
from .model import KEY_ESTABLISHMENT, SIGNATURE, UNKNOWN, Finding
from .scan import Scan
from .schedule import ACCEPTABLE, DEPRECATED, DISALLOWED, NOT_LISTED, Status, status

NOW, NEXT, PLAN = "Now", "Next", "Plan"
LEVELS = [NOW, NEXT, PLAN]
URGENCY = [DISALLOWED, NOT_LISTED, DEPRECATED, ACCEPTABLE]
YEARS = ("secret_years", "trust_years", "migration_years")
FLAGS = ("internet_facing", "high_value")


class SystemsError(ValueError):
    """The description of the systems cannot be used."""


@dataclass(frozen=True)
class System:
    name: str
    paths: tuple[str, ...]
    secret_years: float  # how long data sent or stored today must stay secret
    trust_years: float  # how long a signature made today must be trusted
    migration_years: float  # how long the move will take
    internet_facing: bool
    high_value: bool


@dataclass
class Item:
    system: System
    algorithm: str
    use: str
    status: Status
    level: str
    reasons: list[str]
    places: list[str] = field(default_factory=list)
    low_confidence: bool = False


@dataclass
class Result:
    secrecy: list[Item]
    trust: list[Item]
    unidentified: list[Finding]
    no_system: list[Finding]


def load_systems(path: Path) -> list[System]:
    try:
        content = tomllib.loads(path.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as error:
        raise SystemsError(f"{path}: {error}") from error
    entries = content.get("system")
    if not isinstance(entries, list) or not entries or set(content) != {"system"}:
        raise SystemsError(f"{path}: expected only [[system]] tables")
    systems = [_system(entry) for entry in entries]
    paths = [prefix for system in systems for prefix in system.paths]
    names = [system.name for system in systems]
    for label, values in (("path", paths), ("name", names)):
        repeated = sorted({value for value in values if values.count(value) > 1})
        if repeated:
            raise SystemsError(f"{label} used twice: {', '.join(repeated)}")
    return systems


def _system(entry: object) -> System:
    wanted = {"name", "paths", *YEARS, *FLAGS}
    if not isinstance(entry, dict) or set(entry) != wanted:
        raise SystemsError(f"each system needs exactly: {', '.join(sorted(wanted))}")
    name, paths = entry["name"], entry["paths"]
    if not isinstance(name, str) or not name:
        raise SystemsError("name must be text")
    if not isinstance(paths, list) or not paths or not all(isinstance(p, str) for p in paths):
        raise SystemsError(f"{name}: paths must be a list of text")
    if not all(p.endswith("/") and not p.startswith("/") for p in paths):
        raise SystemsError(f"{name}: each path is a folder inside the scan, such as web/")
    for key in YEARS:
        if type(entry[key]) not in (int, float) or not 0 <= entry[key] <= 200:
            raise SystemsError(f"{name}: {key} must be a number from 0 to 200")
    for key in FLAGS:
        if not isinstance(entry[key], bool):
            raise SystemsError(f"{name}: {key} must be true or false")
    return System(**{**entry, "paths": tuple(paths)})


def owner(file: str, systems: list[System]) -> System | None:
    """The system with the longest matching folder."""
    matches = [(len(p), s) for s in systems for p in s.paths if file.startswith(p)]
    return max(matches, key=lambda match: match[0])[1] if matches else None


def years_after(start: date, years: float) -> date:
    return start + timedelta(days=round(years * 365.25))


def judge(
    system: System, use: str, known: Status, today: date, scenario: date
) -> tuple[str, list[str]]:
    """Apply the rules in docs/prioritisation.md to one algorithm in one system."""
    level, reasons = PLAN, []
    done = years_after(today, system.migration_years)
    keep = system.secret_years if use == KEY_ESTABLISHMENT else system.trust_years
    needed = years_after(done, keep)
    if known.today == DISALLOWED:
        level = NOW
        reasons.append("NIST disallows it for new use today")
    if keep and needed > scenario:
        level = NOW
        what = "Data must stay secret" if use == KEY_ESTABLISHMENT else "Signatures must hold"
        reasons.append(f"{what} until {needed:%Y-%m}, past the scenario date")
    if known.today in {DEPRECATED, NOT_LISTED}:
        level = min(level, NEXT, key=LEVELS.index)
        reasons.append(
            "NIST deprecates it today" if known.today == DEPRECATED else "NIST status not known"
        )
    if known.last_day and done > known.last_day:
        level = min(level, NEXT, key=LEVELS.index)
        reasons.append(f"The move would end after NIST's last day, {known.last_day}")
    return level, reasons or ["No rule makes it urgent"]


def _order(item: Item) -> tuple:
    keep = item.system.secret_years if item.use == KEY_ESTABLISHMENT else item.system.trust_years
    return (
        LEVELS.index(item.level),
        URGENCY.index(item.status.today),
        not item.system.internet_facing,
        not item.system.high_value,
        -keep,
        item.system.name,
        item.algorithm,
    )


def prioritise(result: Scan, systems: list[System], scenario_year: int, today: date) -> Result:
    scenario = date(scenario_year, 1, 1)
    if scenario <= today:
        raise SystemsError("the scenario year must be in the future")
    unidentified = [finding for finding in result.findings if not finding.algorithm]
    no_system, groups = [], defaultdict(list)
    for finding in result.findings:
        if not finding.algorithm or not is_quantum_vulnerable(finding.algorithm):
            continue
        system = owner(finding.file, systems)
        if not system:
            no_system.append(finding)
            continue
        use = finding.use
        if use == UNKNOWN:  # assume the more urgent use, unless there is nothing to keep secret
            use = KEY_ESTABLISHMENT if system.secret_years else SIGNATURE
        known = status(finding, use, today)
        groups[system, finding.algorithm, use, known].append(finding)

    items = []
    for (system, algorithm, use, known), findings in groups.items():
        level, reasons = judge(system, use, known, today, scenario)
        reasons += [known.note] if known.note else []
        if any(finding.use == UNKNOWN for finding in findings):
            assumed = "key establishment" if use == KEY_ESTABLISHMENT else "a signature"
            reasons.append(f"Use not known, treated as {assumed}")
        places = [f.file + (f":{f.line}" if f.line else "") for f in findings]
        low = any(finding.confidence == "low" for finding in findings)
        items.append(Item(system, algorithm, use, known, level, reasons, places, low))
    items.sort(key=_order)
    return Result(
        [item for item in items if item.use == KEY_ESTABLISHMENT],
        [item for item in items if item.use != KEY_ESTABLISHMENT],
        unidentified,
        no_system,
    )


def _cell(text: str) -> str:
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("`", "'")


def _table(items: list[Item]) -> list[str]:
    if not items:
        return ["None."]
    lines = [
        "| # | When | System | Algorithm | NIST status | Last day | Why | Where |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for number, item in enumerate(items, 1):
        why = ". ".join(item.reasons + (["Low confidence"] if item.low_confidence else []))
        where = ", ".join(f"`{_cell(place)}`" for place in item.places)
        last = "Passed" if item.status.today == DISALLOWED else str(item.status.last_day or "-")
        lines.append(
            f"| {number} | {item.level} | {_cell(item.system.name)} | {_cell(item.algorithm)} "
            f"| {item.status.today.capitalize()} | {last} | {why} | {where} |"
        )
    return lines


def _places(findings: list[Finding]) -> list[str]:
    if not findings:
        return ["None."]
    return [
        f"- `{_cell(f.file)}{f':{f.line}' if f.line else ''}`: {_cell(f.algorithm or f.detail)}"
        for f in findings
    ]


def render(result: Result, scan: Scan, scenario_year: int, today: date) -> str:
    unread = sorted({*scan.no_detector, *(name for name, _ in scan.skipped)})
    lines = [
        f"Date: {today}. Scenario: a quantum computer that breaks today's public-key",
        f"cryptography exists from {scenario_year}. This is your planning input, not a forecast.",
        "",
        "## Secrecy: key establishment",
        "",
        *_table(result.secrecy),
        "",
        "## Trust: signatures",
        "",
        *_table(result.trust),
        "",
        "## Not ranked: find out first",
        "",
        "Something is here, but the scanner cannot name the algorithm. Any of these could",
        "belong at the top.",
        "",
        *_places(result.unidentified),
        "",
        "## Not ranked: no system described",
        "",
        *_places(result.no_system),
        "",
        f"The scanner could not read {len(unread)} other files, and it does not find everything.",
    ]
    return "\n".join(lines) + "\n"
