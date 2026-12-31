"""Command line: python -m pqc_readiness scan <folder> | probe <host> <port>"""

import argparse
import sys
from pathlib import Path

from .algorithms import is_quantum_vulnerable
from .cbom import to_json
from .model import Finding
from .scan import Scan, scan
from .tls_probe import ProbeError, probe

NOTICE = (
    "This list is not complete. A scanner finds some cryptography, not all of it;\n"
    "docs/coverage.md shows what this one finds and misses. Treat the result as\n"
    "confidential: it shows where weak points are.\n"
    "VULNERABLE means to a quantum computer. A dash does not mean the choice is safe."
)


def rows(findings: list[Finding]) -> str:
    lines = []
    for item in findings:
        place = item.file + (f":{item.line}" if item.line else "")
        if item.algorithm:
            risk = "VULNERABLE" if is_quantum_vulnerable(item.algorithm) else "-"
        else:
            risk = "UNKNOWN"
        what = item.algorithm or "not identified"
        lines.append(f"{risk:11} {what:20} {item.use:18} {item.confidence:5} {place}")
        if item.detail:
            lines.append(f"{'':11} {item.detail}")
    return "\n".join(lines)


def report(result: Scan) -> str:
    parts = [NOTICE, "", rows(result.findings), ""]
    parts.append(f"{result.files} files, {len(result.findings)} findings")
    if result.no_detector:
        parts += ["", "No detector reads these files:", *(f"  {n}" for n in result.no_detector)]
    if result.skipped:
        parts += ["", "Skipped:", *(f"  {name}: {reason}" for name, reason in result.skipped)]
    return "\n".join(parts)


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pqc_readiness", description=NOTICE)
    commands = parser.add_subparsers(dest="command", required=True)
    files = commands.add_parser("scan", help="scan a folder")
    files.add_argument("folder", type=Path)
    files.add_argument("--cbom", type=Path, help="also write a CycloneDX 1.7 CBOM to this file")
    endpoint = commands.add_parser("probe", help="ask one TLS endpoint what it accepts")
    endpoint.add_argument("host")
    endpoint.add_argument("port", type=int)
    endpoint.add_argument("--openssl", type=Path, default=Path("openssl"), help="OpenSSL 3.5+")
    endpoint.add_argument(
        "--allow-remote", action="store_true", help="probe another machine; you need permission"
    )
    options = parser.parse_args(arguments)
    try:
        if options.command == "probe":
            findings = probe(options.host, options.port, options.openssl, options.allow_remote)
            print(rows(findings))
            return 0
        result = scan(options.folder)
        if options.cbom:
            options.cbom.write_text(to_json(result), encoding="utf-8")
        print(report(result))
        return 0
    except (ProbeError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
