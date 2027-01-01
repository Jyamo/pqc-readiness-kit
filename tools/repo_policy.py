"""Check the repository rules that linters do not cover.

Each check takes plain data and returns a list of problems, so the tests can
feed it a bad example and see it fail.
"""

import json
import re
import sys
from pathlib import Path

import yaml

COOLDOWN_DAYS = 7
PINNED = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")
USES_LINE = re.compile(r"^\s*(?:-\s*)?uses:\s*(\S+)(.*)$")
VERSION_COMMENT = re.compile(r"^\s+# v\d+\.\d+\.\d+$")
PIP_INSTALL = re.compile(r"\bpip3?\s+install\b")
LINK = re.compile(r"\]\(([^)\s]+)\)")
FENCE = re.compile(r"^```.*?^```", re.MULTILINE | re.DOTALL)
PRIMARY = re.compile(
    r"https://(csrc|www)\.nist\.gov/|https://www\.rfc-editor\.org/|docs/adr/|tests/"
)
CITATION = re.compile(
    r"\b(?:FIPS \d+(?:-\d+)?|IR \d+|SP \d+-\d+\w*|CSWP \d+(?:-\w+)?|RFC \d+|EO \d+"
    r"|M-\d\d-\d\d|CNSA \d\.\d)\b"
)
THREAT_STATES = {"Tested", "Planned", "Not covered"}
PR_REFERENCE = re.compile(r"(?<![\w/&])#\d+\b|/pull/\d+|\bPR\s*#?\d+\b", re.IGNORECASE)

# The only write permissions any job may hold.
ALLOWED_WRITES = {
    ("codeql.yml", "analyze", "security-events"),
    ("scorecard.yml", "scorecard", "security-events"),
    ("scorecard.yml", "scorecard", "id-token"),
}


def check_workflow(name: str, text: str) -> list[str]:
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        match = USES_LINE.match(line)
        if not match:
            continue
        if not PINNED.match(match[1]):
            found.append(f"{name}:{number}: action is not pinned to a full commit SHA")
        elif not VERSION_COMMENT.match(match[2]):
            found.append(f"{name}:{number}: pinned action has no '# vX.Y.Z' comment")

    workflow = yaml.safe_load(text)
    if workflow.get("permissions") != {}:
        found.append(f"{name}: top-level permissions must be empty")
    for job_id, job in workflow["jobs"].items():
        found += _check_job(name, job_id, job)
    return found


def _check_job(name: str, job_id: str, job: dict) -> list[str]:
    found = []
    permissions = job.get("permissions")
    if not isinstance(permissions, dict):
        found.append(f"{name}: job {job_id} must list its permissions")
        permissions = {}
    for scope, level in permissions.items():
        if level == "write" and (name, job_id, scope) not in ALLOWED_WRITES:
            found.append(f"{name}: job {job_id} may not have {scope}: write")
    if "timeout-minutes" not in job:
        found.append(f"{name}: job {job_id} has no timeout")
    for step in job.get("steps", []):
        if step.get("uses", "").startswith("actions/checkout@") and (
            step.get("with", {}).get("persist-credentials") is not False
        ):
            found.append(f"{name}: job {job_id} checkout keeps credentials")
        for line in step.get("run", "").splitlines():
            if PIP_INSTALL.search(line) and "--require-hashes" not in line:
                found.append(f"{name}: job {job_id} runs pip install without --require-hashes")
    return found


def check_gate(text: str, ruleset: dict) -> list[str]:
    jobs = yaml.safe_load(text)["jobs"]
    gate = jobs.get("gate")
    if gate is None:
        return ["ci.yml: no gate job"]
    found = []
    if gate.get("if") != "always()":
        found.append("ci.yml: gate must run with if: always()")
    missing = set(jobs) - {"gate"} - set(gate.get("needs", []))
    if missing:
        found.append(f"ci.yml: gate does not wait for {sorted(missing)}")
    for job_id, job in jobs.items():
        if job_id != "gate" and "if" in job:
            found.append(f"ci.yml: job {job_id} is conditional, so it could be skipped")
        if "continue-on-error" in job or any("continue-on-error" in s for s in job["steps"]):
            found.append(f"ci.yml: job {job_id} hides failures with continue-on-error")
    required = [
        check["context"]
        for rule in ruleset["rules"]
        if rule["type"] == "required_status_checks"
        for check in rule["parameters"]["required_status_checks"]
    ]
    if required != [gate.get("name", "gate")]:
        found.append(f"ruleset must require only the gate, not {required}")
    return found


def check_dependabot(text: str) -> list[str]:
    return [
        f"dependabot.yml: {update['package-ecosystem']} needs a {COOLDOWN_DAYS}-day cooldown"
        for update in yaml.safe_load(text)["updates"]
        if update.get("cooldown", {}).get("default-days", 0) < COOLDOWN_DAYS
    ]


def check_requirements(name: str, text: str) -> list[str]:
    logical = re.sub(r"\\\n\s*", " ", text)
    return [
        f"{name}: {line.split()[0]} is not an exact version with a hash"
        for line in logical.splitlines()
        if line.strip()
        and not line.lstrip().startswith("#")
        and not re.match(r"^[\w.-]+==\S+ .*--hash=sha256:[0-9a-f]{64}", line)
    ]


def check_markdown(path: Path, root: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    name = path.relative_to(root)
    found = [
        f"{name}: refers to a pull request number ({match[0]})"
        for match in PR_REFERENCE.finditer(text)
    ]
    for target in links(text):
        if re.match(r"[a-z]+:", target):
            continue
        file, _, anchor = target.partition("#")
        page = path.parent / file if file else path
        if not page.exists():
            found.append(f"{name}: broken link to {target}")
        elif anchor and anchor not in heading_anchors(page.read_text(encoding="utf-8")):
            found.append(f"{name}: no heading for {target}")
    return found


def links(text: str) -> list[str]:
    return LINK.findall(FENCE.sub("", text))


def heading_anchors(text: str) -> set[str]:
    """Anchors GitHub gives to headings. Repeated headings are not numbered here."""
    headings = re.findall(r"^#+ (.+)$", FENCE.sub("", text), re.MULTILINE)
    return {re.sub(r"[^\w\- ]", "", h.lower()).strip().replace(" ", "-") for h in headings}


def table_rows(text: str) -> list[list[str]]:
    lines = [line for line in text.splitlines() if line.startswith("|")]
    return [[cell.strip() for cell in line.strip("|").split("|")] for line in lines]


def check_citations(name: str, text: str, sources: str) -> list[str]:
    listed = {row[0] for row in table_rows(sources)}
    return [
        f"{name}: {citation} is not listed in docs/sources.md"
        for citation in sorted(set(CITATION.findall(text)) - listed)
    ]


def check_threat_model(text: str) -> list[str]:
    rows = [row for row in table_rows(text) if re.fullmatch(r"[A-Z]\d+", row[0])]
    if not rows:
        return ["threat model: no threats found"]
    found = []
    for row in rows:
        threat, state, evidence = row[0], row[3], row[4]
        if state not in THREAT_STATES:
            found.append(f"threat model: {threat} has unknown state {state!r}")
        if state == "Tested" and not re.search(r"\]\(\.\./(tests|tools)/", evidence):
            found.append(f"threat model: {threat} is Tested but links to no test or tool")
        if state != "Tested" and links(evidence):
            found.append(f"threat model: {threat} is {state} but links to evidence")
    return found


def check_crosswalk(text: str) -> list[str]:
    """Every row links to a file, or says that it is not tested."""
    guidance, frameworks = text.split("## Security frameworks")
    rows = [row for row in table_rows(guidance) if row[0] != "Source" and row[0].strip("-")]
    found = [] if rows else ["crosswalk: no rows found"]
    for row in rows:
        name, state, evidence = f"{row[0]} {row[1]}", row[3], row[4]
        if state not in {"Tested", "Not tested", "Not covered"}:
            found.append(f"crosswalk: {name} has unknown state {state!r}")
        if (state == "Tested") != ("](../tests/" in evidence):
            found.append(f"crosswalk: {name} is {state}, which does not match its evidence")
    for row in table_rows(frameworks)[2:]:
        if "](../tests/" not in row[-1]:
            found.append(f"crosswalk: {row[0]} links to no test")
    return found


def check_playbook(text: str) -> list[str]:
    steps = re.findall(r"^## (Step \d+)(.*?)(?=^## )", text, re.MULTILINE | re.DOTALL)
    found = [] if steps else ["playbook: no steps found"]
    for name, body in steps:
        parts = dict(
            re.findall(r"^- \*\*(.+?):\*\* (.*?)(?=^- |\Z)", body, re.MULTILINE | re.DOTALL)
        )
        found += [
            f"playbook: {name} does not say {part!r}"
            for part in ("Do", "Go on when", "Roll back", "Evidence")
            if part not in parts
        ]
        evidence = parts.get("Evidence", "")
        if not links(evidence) and "not tested" not in evidence.lower():
            found.append(f"playbook: {name} has no evidence and does not say so")
    return found


def check_questions(text: str) -> list[str]:
    """At most five questions, each answered in 2 or 3 sentences that link to a source."""
    section = text.partition("## Common questions\n")[2].partition("\n## ")[0]
    parts = re.split(r"^\*\*(.+\?)\*\*$", section, flags=re.MULTILINE)
    blocks = list(zip(parts[1::2], parts[2::2], strict=True))
    found = [] if 1 <= len(blocks) <= 5 else [f"README: {len(blocks)} questions, not 1 to 5"]
    for question, answer in blocks:
        sources = [link for link in links(answer) if PRIMARY.match(link)]
        prose = re.sub(r"\]\(\S+?\)", "]", answer)
        sentences = len(re.findall(r"[.?!](?=\s|$)", prose))
        if sentences not in {2, 3}:
            found.append(f"README: {question!r} has {sentences} sentences, not 2 or 3")
        if not sources:
            found.append(f"README: {question!r} links to no primary source, ADR or test")
    return found


def markdown_files(root: Path) -> list[Path]:
    folders = ("docs", "demo", "estate")
    nested = [path for folder in folders for path in root.glob(f"{folder}/**/*.md")]
    return sorted([*root.glob("*.md"), *nested])


def check_repository(root: Path) -> list[str]:
    github = root / ".github"
    workflows = sorted([*github.glob("workflows/*.yml"), *github.glob("workflows/*.yaml")])
    found = []
    for path in workflows:
        found += check_workflow(path.name, path.read_text(encoding="utf-8"))
    found += check_gate(
        (github / "workflows/ci.yml").read_text(encoding="utf-8"),
        json.loads((github / "rulesets/main.json").read_text(encoding="utf-8")),
    )
    found += check_dependabot((github / "dependabot.yml").read_text(encoding="utf-8"))
    for path in sorted((root / "requirements").glob("*.txt")):
        found += check_requirements(path.name, path.read_text(encoding="utf-8"))
    sources = root / "docs/sources.md"
    for path in markdown_files(root):
        found += check_markdown(path, root)
        if path != sources:
            name = path.relative_to(root).as_posix()
            text = path.read_text(encoding="utf-8")
            found += check_citations(name, text, sources.read_text(encoding="utf-8"))
    found += check_questions((root / "README.md").read_text(encoding="utf-8"))
    for page, check in {
        "threat-model": check_threat_model,
        "crosswalk": check_crosswalk,
        "playbook": check_playbook,
    }.items():
        found += check((root / f"docs/{page}.md").read_text(encoding="utf-8"))
    return found


if __name__ == "__main__":
    issues = check_repository(Path(__file__).resolve().parent.parent)
    for issue in issues:
        print(issue)
    sys.exit(1 if issues else 0)
