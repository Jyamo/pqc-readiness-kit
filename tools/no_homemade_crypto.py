"""Look for signs that someone has implemented cryptography in Python.

This is a guard, not proof: it knows a few tell-tale constants, operations and
names, and it can be evaded. See docs/adr/0003-no-home-made-cryptography.md.
"""

import ast
import sys
from pathlib import Path

CONSTANTS = {
    0x67452301: "MD5 or SHA-1 initial state",
    0x6A09E667: "SHA-256 initial state",
    0x428A2F98: "SHA-256 round constant",
    0x8000000080008082: "Keccak round constant",
    0x61707865: "ChaCha20 constant",
    121665: "Curve25519 constant",
    121666: "Curve25519 constant",
    2**255 - 19: "Curve25519 prime",
    3329: "ML-KEM modulus",
    8380417: "ML-DSA modulus",
}
AES_SBOX_START = [0x63, 0x7C, 0x77, 0x7B]
FUNCTION_NAMES = {
    "ntt",
    "inverse_ntt",
    "inv_ntt",
    "keccak_f",
    "mix_columns",
    "modexp",
    "mod_exp",
    "point_add",
    "scalar_mult",
    "sub_bytes",
}
FOLDERS = ("src", "tools", "tests", "demo", "estate")
# These two files must contain the patterns in order to look for them.
EXEMPT = {"tools/no_homemade_crypto.py", "tests/test_no_homemade_crypto.py"}


def _reason(node: ast.AST) -> str | None:
    match node:
        case ast.Constant(value=int() as value) if value in CONSTANTS:
            return CONSTANTS[value]
        case ast.List(elts=items) | ast.Tuple(elts=items):
            start = [item.value for item in items[:4] if isinstance(item, ast.Constant)]
            return "AES S-box" if start == AES_SBOX_START else None
        case ast.Call(func=ast.Name(id="pow"), args=args, keywords=keywords):
            return "modular exponentiation" if len(args) + len(keywords) == 3 else None
        case ast.FunctionDef(name=name) if name.lower().strip("_") in FUNCTION_NAMES:
            return f"function named {name}"
    return None


def check_source(name: str, text: str) -> list[str]:
    return [
        f"{name}:{node.lineno}: looks like home-made cryptography ({reason})"
        for node in ast.walk(ast.parse(text))
        if (reason := _reason(node))
    ]


def check_repository(root: Path) -> list[str]:
    found = []
    for path in sorted(p for folder in FOLDERS for p in (root / folder).rglob("*.py")):
        name = path.relative_to(root).as_posix()
        if name not in EXEMPT:
            found += check_source(name, path.read_text(encoding="utf-8"))
    return found


if __name__ == "__main__":
    issues = check_repository(Path(__file__).resolve().parent.parent)
    for issue in issues:
        print(issue)
    sys.exit(1 if issues else 0)
