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
LINK = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)\)")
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
    for target in LINK.findall(text):
        if re.match(r"[a-z]+:", target) or target.startswith("#"):
            continue
        if not (path.parent / target.split("#")[0]).exists():
            found.append(f"{name}: broken link to {target}")
    return found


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
    for path in sorted([*root.glob("*.md"), *root.glob("docs/**/*.md")]):
        found += check_markdown(path, root)
    return found


if __name__ == "__main__":
    issues = check_repository(Path(__file__).resolve().parent.parent)
    for issue in issues:
        print(issue)
    sys.exit(1 if issues else 0)
