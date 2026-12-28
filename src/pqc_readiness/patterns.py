"""Go, Java and JavaScript calls, matched by pattern after comments are removed.

This is a heuristic: it does not parse the language, so every result has low
confidence. It cannot see an algorithm held in a variable.
"""

import re
from pathlib import PurePosixPath

from .model import ENCRYPTION, KEY_ESTABLISHMENT, SIGNATURE, UNKNOWN, Finding

GO = [
    (r"\brsa\.GenerateKey\([^,()]+,\s*(\d+)\)", "RSA-{}", UNKNOWN),
    (r"\becdsa\.GenerateKey\(elliptic\.P(256|384|521)\(\)", "EC-P-{}", SIGNATURE),
    (r"\bed25519\.GenerateKey\(", "Ed25519", SIGNATURE),
    (r"\becdh\.P(256|384|521)\(\)", "EC-P-{}", KEY_ESTABLISHMENT),
    (r"\becdh\.X25519\(\)", "X25519", KEY_ESTABLISHMENT),
    (r"\bmlkem\.GenerateKey(768|1024)\(", "ML-KEM-{}", KEY_ESTABLISHMENT),
]
JAVA = [
    (r'\bKeyPairGenerator\.getInstance\("(RSA|EC|DSA|Ed25519|X25519)"', "{}", UNKNOWN),
    (r'\bSignature\.getInstance\("\w+with(RSA|DSA)"', "{}", SIGNATURE),
    (r'\bSignature\.getInstance\("\w+with(EC)DSA"', "{}", SIGNATURE),
    (r'\bCipher\.getInstance\("(RSA)/', "{}", KEY_ESTABLISHMENT),
    (r'\bCipher\.getInstance\("AES/(GCM|CBC)/', "AES-{}", ENCRYPTION),
    (r'\bKeyAgreement\.getInstance\("(X25519|X448)"', "{}", KEY_ESTABLISHMENT),
    (r'\bKeyAgreement\.getInstance\("(EC)DH"', "{}", KEY_ESTABLISHMENT),
]
JAVASCRIPT = [
    (r"""\bgenerateKeyPair(?:Sync)?\(\s*["']rsa(?:-pss)?["']""", "RSA", UNKNOWN),
    (r"""\bgenerateKeyPair(?:Sync)?\(\s*["']ec["']""", "EC", UNKNOWN),
    (r"""\bgenerateKeyPair(?:Sync)?\(\s*["']ed25519["']""", "Ed25519", SIGNATURE),
    (r"""\bgenerateKeyPair(?:Sync)?\(\s*["']x25519["']""", "X25519", KEY_ESTABLISHMENT),
    (r"""\bcreateSign\(\s*["']RSA-""", "RSA", SIGNATURE),
    (r"""\bcreateECDH\(""", "EC", KEY_ESTABLISHMENT),
]
LANGUAGES = {
    ".go": GO,
    ".java": JAVA,
    ".js": JAVASCRIPT,
    ".mjs": JAVASCRIPT,
    ".cjs": JAVASCRIPT,
    ".ts": JAVASCRIPT,
}
# A string is matched first, so that // inside a string does not start a comment.
COMMENT_OR_STRING = re.compile(
    r"""(?P<string>"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`[^`]*`)|//[^\n]*|/\*.*?(?:\*/|\Z)""",
    re.DOTALL,
)


def without_comments(text: str) -> str:
    """Blank out comments but keep every line where it was."""
    return COMMENT_OR_STRING.sub(
        lambda match: match[0] if match["string"] else "\n" * match[0].count("\n"), text
    )


def detect(file: str, data: bytes) -> list[Finding] | None:
    rules = LANGUAGES.get(PurePosixPath(file).suffix)
    if rules is None:
        return None
    text = without_comments(data.decode("utf-8", errors="replace"))
    found = set()
    for pattern, template, use in rules:
        for match in re.finditer(pattern, text):
            value = match[1] if match.lastindex else ""
            line = text.count("\n", 0, match.start()) + 1
            algorithm = template.format(value)
            found.add(Finding(file, line, "source", algorithm, use, confidence="low"))
    return sorted(found, key=lambda f: (f.line, f.algorithm))
