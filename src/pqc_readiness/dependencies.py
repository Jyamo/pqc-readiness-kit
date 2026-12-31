"""Cryptography libraries named in dependency manifests.

A manifest shows that a library is present, not which algorithms are used.
"""

import json
import re
from pathlib import PurePosixPath

from .model import Finding

PYTHON = {
    "cryptography",
    "ecdsa",
    "m2crypto",
    "paramiko",
    "pycryptodome",
    "pycryptodomex",
    "pyjwt",
    "pynacl",
    "pyopenssl",
    "python-jose",
    "rsa",
}
NODE = {
    "crypto-js",
    "elliptic",
    "jose",
    "jsonwebtoken",
    "node-forge",
    "node-rsa",
    "openpgp",
    "sshpk",
    "tweetnacl",
}
GO = {"golang.org/x/crypto", "github.com/cloudflare/circl", "github.com/golang-jwt/jwt"}


def _finding(file: str, line: int | None, detail: str) -> Finding:
    return Finding(file, line, "dependency", None, confidence="low", detail=detail)


def _lines(file: str, text: str, pattern: str, known: set[str]) -> list[Finding]:
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        match = re.match(pattern, line)
        name = match[1].lower().replace("_", "-") if match else ""
        name = re.sub(r"/v\d+$", "", name)
        if name in known:
            found.append(_finding(file, number, f"Library {name}, use unknown"))
    return found


def _package_json(file: str, text: str) -> list[Finding]:
    try:
        content = json.loads(text)
        sections = [content.get(key) or {} for key in ("dependencies", "devDependencies")]
        names = sorted({name for section in sections for name in section} & NODE)
    except (ValueError, AttributeError, TypeError, RecursionError):
        return [_finding(file, None, "package.json could not be parsed")]
    lines = text.splitlines()
    return [
        _finding(
            file,
            next((n for n, line in enumerate(lines, 1) if f'"{name}"' in line), None),
            f"Library {name}, use unknown",
        )
        for name in names
    ]


def detect(file: str, data: bytes) -> list[Finding] | None:
    name = PurePosixPath(file).name
    text = data.decode("utf-8", errors="replace")
    if re.fullmatch(r"requirements[\w.-]*\.(?:txt|in)", name):
        return _lines(file, text, r"\s*([A-Za-z0-9][\w.-]*)", PYTHON)
    if name == "package.json":
        return _package_json(file, text)
    if name == "go.mod":
        return _lines(file, text, r"\s*(?:require\s+)?([\w.-]+(?:/[\w.-]+)+)\s+v\d", GO)
    return None
