"""Cryptography calls in Python source, read from the syntax tree.

The code is parsed, never imported or run. Only calls to names that can be traced
to an import are recognised. An algorithm chosen at run time is not.
"""

import ast
import warnings
from collections.abc import Callable

from .model import ENCRYPTION, HASH, KEY_ESTABLISHMENT, SIGNATURE, UNKNOWN, Finding

ASYMMETRIC = "cryptography.hazmat.primitives.asymmetric."
AEAD = "cryptography.hazmat.primitives.ciphers.aead."
HASHES = "cryptography.hazmat.primitives.hashes."
CURVES = {"SECP256R1": "P-256", "SECP384R1": "P-384", "SECP521R1": "P-521"}
HASH_NAMES = {
    "MD5": "MD5",
    "SHA1": "SHA-1",
    "SHA224": "SHA-224",
    "SHA256": "SHA-256",
    "SHA384": "SHA-384",
    "SHA512": "SHA-512",
    "SHA3_256": "SHA3-256",
    "SHA3_384": "SHA3-384",
    "SHA3_512": "SHA3-512",
}
# Calls that name the whole algorithm.
FIXED = {
    f"{ASYMMETRIC}ed25519.Ed25519PrivateKey.generate": ("Ed25519", SIGNATURE),
    f"{ASYMMETRIC}ed448.Ed448PrivateKey.generate": ("Ed448", SIGNATURE),
    f"{ASYMMETRIC}x25519.X25519PrivateKey.generate": ("X25519", KEY_ESTABLISHMENT),
    f"{ASYMMETRIC}x448.X448PrivateKey.generate": ("X448", KEY_ESTABLISHMENT),
    f"{ASYMMETRIC}mlkem.MLKEM768PrivateKey.generate": ("ML-KEM-768", KEY_ESTABLISHMENT),
    f"{ASYMMETRIC}mlkem.MLKEM1024PrivateKey.generate": ("ML-KEM-1024", KEY_ESTABLISHMENT),
    f"{ASYMMETRIC}mldsa.MLDSA44PrivateKey.generate": ("ML-DSA-44", SIGNATURE),
    f"{ASYMMETRIC}mldsa.MLDSA65PrivateKey.generate": ("ML-DSA-65", SIGNATURE),
    f"{ASYMMETRIC}mldsa.MLDSA87PrivateKey.generate": ("ML-DSA-87", SIGNATURE),
    f"{AEAD}ChaCha20Poly1305.generate_key": ("ChaCha20-Poly1305", ENCRYPTION),
    **{HASHES + name: (algorithm, HASH) for name, algorithm in HASH_NAMES.items()},
    **{f"hashlib.{name.lower()}": (algorithm, HASH) for name, algorithm in HASH_NAMES.items()},
}
# Calls with the key size as an argument: position, keyword, name, use.
SIZED = {
    f"{ASYMMETRIC}rsa.generate_private_key": (1, "key_size", "RSA-{}", UNKNOWN),
    f"{ASYMMETRIC}dsa.generate_private_key": (0, "key_size", "DSA-{}", SIGNATURE),
    f"{ASYMMETRIC}dh.generate_parameters": (1, "key_size", "FFDH-{}", KEY_ESTABLISHMENT),
    f"{AEAD}AESGCM.generate_key": (0, "bit_length", "AES-{}-GCM", ENCRYPTION),
    "Crypto.PublicKey.RSA.generate": (0, "bits", "RSA-{}", UNKNOWN),
}
# Other calls in the same file that show what an RSA or EC key is for.
PURPOSE = {
    "RSA": {
        f"{ASYMMETRIC}padding.OAEP": KEY_ESTABLISHMENT,
        f"{ASYMMETRIC}padding.PSS": SIGNATURE,
        "Crypto.Cipher.PKCS1_OAEP.new": KEY_ESTABLISHMENT,
        "Crypto.Signature.pss.new": SIGNATURE,
    },
    "EC": {f"{ASYMMETRIC}ec.ECDSA": SIGNATURE, f"{ASYMMETRIC}ec.ECDH": KEY_ESTABLISHMENT},
}


def imported_names(tree: ast.AST) -> dict[str, str]:
    names = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                top = item.name.split(".")[0]
                names[item.asname or top] = item.name if item.asname else top
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for item in node.names:
                names[item.asname or item.name] = f"{node.module}.{item.name}"
    return names


def full_name(node: ast.AST, names: dict[str, str]) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name) or node.id not in names:
        return ""
    return ".".join([names[node.id], *reversed(parts)])


def argument(call: ast.Call, position: int, keyword: str) -> ast.expr | None:
    for item in call.keywords:
        if item.arg == keyword:
            return item.value
    return call.args[position] if len(call.args) > position else None


def detect(file: str, data: bytes) -> list[Finding] | None:
    if not file.endswith((".py", ".pyw")):
        return None
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(data)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        detail = "Python file could not be parsed"
        return [Finding(file, None, "source", None, confidence="low", detail=detail)]
    names = imported_names(tree)
    calls = [
        (name, node)
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and (name := full_name(node.func, names))
    ]
    called = {name for name, _ in calls}
    use_of = _purposes(called)
    found = [
        finding
        for name, call in calls
        if (finding := _finding(file, name, call, called, use_of, lambda n: full_name(n, names)))
    ]
    return sorted(set(found), key=lambda f: (f.line, f.algorithm or ""))


def _purposes(called: set[str]) -> dict[str, str]:
    """A use is given only if every sign in the file points the same way."""
    result = {}
    for family, signs in PURPOSE.items():
        uses = {use for name, use in signs.items() if name in called}
        result[family] = uses.pop() if len(uses) == 1 else UNKNOWN
    return result


def _finding(
    file: str,
    name: str,
    call: ast.Call,
    called: set[str],
    use_of: dict[str, str],
    resolve: Callable[[ast.AST], str],
) -> Finding | None:
    line = call.lineno
    if name in FIXED:
        algorithm, use = FIXED[name]
        return Finding(file, line, "source", algorithm, use)
    if name in SIZED:
        position, keyword, template, use = SIZED[name]
        size = argument(call, position, keyword)
        known = isinstance(size, ast.Constant) and isinstance(size.value, int)
        algorithm = template.format(size.value) if known else template.replace("-{}", "")
        detail = "" if known else "Key size is not a fixed number"
        use = use_of.get(algorithm.split("-")[0], use)
        return Finding(file, line, "source", algorithm, use, detail=detail)
    if name == f"{AEAD}AESGCM" and f"{AEAD}AESGCM.generate_key" not in called:
        # With generate_key in the same file, that call is reported, with the key size.
        return Finding(file, line, "source", "AES-GCM", ENCRYPTION)
    if name == f"{ASYMMETRIC}ec.generate_private_key":
        curve = argument(call, 0, "curve")
        curve = curve.func if isinstance(curve, ast.Call) else curve
        short = CURVES.get(resolve(curve).rpartition(".")[2]) if curve is not None else None
        if short:
            return Finding(file, line, "source", f"EC-{short}", use_of["EC"])
        return Finding(file, line, "source", "EC", use_of["EC"], detail="Curve is not known")
    return None
