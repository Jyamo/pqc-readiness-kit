"""TLS and SSH settings in nginx, sshd and OpenSSL configuration files.

Explicit settings are read. A setting that is left out is reported as unknown,
because the result then depends on the installed version. Included files are not
followed, but every file in the scanned folder is read on its own.
"""

import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from .algorithms import (
    SSH_HOST_KEYS,
    SSH_KEY_EXCHANGE,
    TLS_GROUPS,
    is_quantum_vulnerable,
    tls12_suite,
)
from .model import ENCRYPTION, KEY_ESTABLISHMENT, SIGNATURE, Finding

NGINX_PART = re.compile(r"""\s+|\#[^\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[;{}]|[^\s;{}"']+""")
NGINX_HINT = re.compile(r"^\s*(?:http|server)\s*\{", re.MULTILINE)
TLS12_ALLOWED = "TLS 1.2 still allowed, so classical key exchange remains possible"
OLD_TLS = {"SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2"}


def partial(file: str, line: int | None, detail: str) -> Finding:
    return Finding(file, line, "config", None, confidence="low", detail=detail)


def group_findings(file: str, line: int, value: str) -> list[Finding]:
    """Read an OpenSSL group list, such as X25519:prime256v1 or *P-256/P-384."""
    found = []
    for item in filter(None, (part.strip() for part in re.split(r"[:/]", value))):
        algorithm = TLS_GROUPS.get(item.lstrip("?*").lower())
        found.append(
            Finding(file, line, "config", algorithm, KEY_ESTABLISHMENT)
            if algorithm
            else partial(file, line, f"Group {item} is a default or is not known to the scanner")
        )
    return found


@dataclass
class Block:
    name: str
    parent: "Block | None" = None
    settings: dict[str, list[tuple[int, list[str]]]] = field(default_factory=dict)

    def get(self, name: str) -> tuple[int, list[str]] | None:
        """The last value set here, or the one inherited from the enclosing block."""
        if name in self.settings:
            return self.settings[name][-1]
        return self.parent.get(name) if self.parent else None


def parse_nginx(text: str) -> list[Block]:
    root = Block("")
    blocks, current, words, line, position = [root], root, [], 1, 0
    word_line = 1
    while position < len(text):
        match = NGINX_PART.match(text, position)
        if not match:
            raise ValueError("unbalanced quote")
        part, position = match[0], match.end()
        if part == ";":
            if words:
                current.settings.setdefault(words[0], []).append((word_line, words[1:]))
            words = []
        elif part == "{":
            current = Block(words[0] if words else "", current)
            blocks.append(current)
            words = []
        elif part == "}":
            if current.parent is None:
                raise ValueError("unbalanced brace")
            current, words = current.parent, []
        elif not part.isspace() and not part.startswith("#"):
            word_line = word_line if words else line
            words.append(part.strip("\"'"))
        line += part.count("\n")
    if current is not root:
        raise ValueError("unbalanced brace")
    return blocks


def nginx_server(file: str, server: Block) -> list[Finding]:
    listen = [
        number for number, words in server.settings.get("listen", []) if {"ssl", "quic"} & {*words}
    ]
    if not listen:
        return []
    protocols, ciphers = server.get("ssl_protocols"), server.get("ssl_ciphers")
    groups = server.get("ssl_ecdh_curve")
    found = group_findings(file, groups[0], groups[1][0]) if groups else []
    if not (protocols or ciphers or groups):
        return [
            partial(file, listen[0], "TLS is on, but protocols, ciphers and groups are not set")
        ]

    old_tls = not protocols or bool(OLD_TLS & {*protocols[1]})
    ephemeral = not protocols or "TLSv1.3" in protocols[1]
    if old_tls and ciphers:
        suites = {name: tls12_suite(name) for name in ciphers[1][0].split(":") if name}
        rules = [name for name, suite in suites.items() if not suite]
        if rules:
            detail = f"Cipher rules are not expanded: {', '.join(rules)}"
            found.append(partial(file, ciphers[0], detail))
            ephemeral = True
        for exchange, bulk in filter(None, suites.values()):
            ephemeral |= exchange == "ECDHE"
            if exchange != "ECDHE":  # for ECDHE, the groups say which algorithm is used
                found.append(Finding(file, ciphers[0], "config", exchange, KEY_ESTABLISHMENT))
            found += [Finding(file, ciphers[0], "config", item, ENCRYPTION) for item in bulk]
    elif old_tls:
        line = protocols[0] if protocols else listen[0]
        detail = "TLS 1.2 or older is allowed with no cipher list, so static RSA may be accepted"
        found.append(partial(file, line, detail))
        ephemeral = True
    if ephemeral and not groups:
        found.append(partial(file, listen[0], "Key exchange groups are not set"))
    return found


def detect_nginx(file: str, text: str) -> list[Finding]:
    found = []
    for block in parse_nginx(text):
        if block.name == "server":
            found += nginx_server(file, block)
    return found


def detect_sshd(file: str, text: str) -> list[Finding]:
    names = {name.lower(): name for name in ("KexAlgorithms", "HostKeyAlgorithms")}
    tables = {
        "kexalgorithms": (SSH_KEY_EXCHANGE, KEY_ESTABLISHMENT),
        "hostkeyalgorithms": (SSH_HOST_KEYS, SIGNATURE),
    }
    found, seen = [], set()
    for number, line in enumerate(text.splitlines(), 1):
        words = line.replace("=", " ", 1).split()
        if len(words) < 2 or words[0].startswith("#"):
            continue
        keyword = words[0].lower()
        if keyword not in tables or keyword in seen:  # sshd uses the first value it reads
            continue
        seen.add(keyword)
        table, use = tables[keyword]
        value = words[1].strip('"')
        if value[0] in "+-^":
            found.append(partial(file, number, f"{words[0]} changes the default list"))
            if value[0] == "-":
                continue
        for name in filter(None, value.lstrip("+^").split(",")):
            algorithm = table.get(name)
            found.append(
                Finding(file, number, "config", algorithm, use)
                if algorithm
                else partial(file, number, f"{name} is not known to the scanner")
            )
    missing = [name for keyword, name in names.items() if keyword not in seen]
    if missing:
        found.append(partial(file, None, f"Not set, so defaults apply: {', '.join(missing)}"))
    return found


def detect_openssl(file: str, text: str) -> list[Finding]:
    found, section = [], ""
    hybrid_only: dict[str, int] = {}  # section: line of its group list
    tls13_only = set()
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#")[0].strip()
        if line.startswith("["):
            section = line.strip("[] \t")
            continue
        name, separator, value = (part.strip() for part in line.partition("="))
        if not separator:
            continue
        if name.lower() in {"groups", "curves"}:
            groups = group_findings(file, number, value)
            found += groups
            hybrid_only.pop(section, None)  # the last setting in a section counts
            if groups and not any(_may_be_classical(group) for group in groups):
                hybrid_only[section] = number
        elif name.lower() == "minprotocol":
            tls13_only.discard(section)
            if value == "TLSv1.3":  # OpenSSL compares this name exactly
                tls13_only.add(section)
    return found + [
        partial(file, number, TLS12_ALLOWED)
        for section, number in hybrid_only.items()
        if section not in tls13_only
    ]


def _may_be_classical(finding: Finding) -> bool:
    return not finding.algorithm or is_quantum_vulnerable(finding.algorithm)


def detect(file: str, data: bytes) -> list[Finding] | None:
    path = PurePosixPath(file)
    if path.name != "sshd_config" and path.suffix not in {".conf", ".cnf"}:
        return None
    text = data.decode("utf-8", errors="replace")
    if path.name == "sshd_config":
        return detect_sshd(file, text)
    if path.suffix == ".cnf":
        return detect_openssl(file, text)
    if path.name == "nginx.conf" or NGINX_HINT.search(text):
        try:
            return detect_nginx(file, text)
        except ValueError as error:
            return [partial(file, None, f"nginx file could not be parsed: {error}")]
    return None
