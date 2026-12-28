"""Certificates, requests, keys and keystores.

Files are parsed, never decrypted: no password is tried, so a keystore built to
be slow to open costs nothing. RSA keys are not validated either. Checking the
primes of a huge crafted key can take minutes, and only the size is reported.
"""

import re
import warnings
from pathlib import PurePosixPath

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import (
    dh,
    dsa,
    ec,
    ed448,
    ed25519,
    mldsa,
    mlkem,
    rsa,
    x448,
    x25519,
)
from cryptography.hazmat.primitives.serialization import (
    load_der_private_key,
    load_der_public_key,
    load_pem_private_key,
    load_pem_public_key,
    load_ssh_private_key,
    load_ssh_public_key,
)
from cryptography.utils import CryptographyDeprecationWarning

from .model import KEY_ESTABLISHMENT, SIGNATURE, UNKNOWN, Finding

CURVES = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}
FIXED = (
    (ed25519.Ed25519PublicKey, "Ed25519", SIGNATURE),
    (ed448.Ed448PublicKey, "Ed448", SIGNATURE),
    (mldsa.MLDSA44PublicKey, "ML-DSA-44", SIGNATURE),
    (mldsa.MLDSA65PublicKey, "ML-DSA-65", SIGNATURE),
    (mldsa.MLDSA87PublicKey, "ML-DSA-87", SIGNATURE),
    (x25519.X25519PublicKey, "X25519", KEY_ESTABLISHMENT),
    (x448.X448PublicKey, "X448", KEY_ESTABLISHMENT),
    (mlkem.MLKEM768PublicKey, "ML-KEM-768", KEY_ESTABLISHMENT),
    (mlkem.MLKEM1024PublicKey, "ML-KEM-1024", KEY_ESTABLISHMENT),
)
PEM_LINE = re.compile(rb"-----(BEGIN|END) ([A-Z0-9 ]+)-----")
BASE64_LINE = re.compile(rb"[A-Za-z0-9+/=]+")
SSH_KEY = re.compile(
    rb"(?:^|\s)((?:ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)) AAAA[A-Za-z0-9+/=]+)"
)
KEYSTORE_SUFFIXES = {".p12", ".pfx"}
JAVA_KEYSTORE = (b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce")
DER_SUFFIXES = {".cer", ".crt", ".der"}
SIZE_ONLY = {"unsafe_skip_rsa_key_validation": True}  # the key is never used
LOCKED = "Encrypted. No password was tried"


def describe(public_key) -> tuple[str, str] | None:
    """Name a public key and its use. RSA and EC keys do not reveal their use."""
    for kind, name, use in FIXED:
        if isinstance(public_key, kind):
            return name, use
    if isinstance(public_key, rsa.RSAPublicKey):
        return f"RSA-{public_key.key_size}", UNKNOWN
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        curve = public_key.curve.name
        return f"EC-{CURVES.get(curve, curve)}", UNKNOWN
    if isinstance(public_key, dsa.DSAPublicKey):
        return f"DSA-{public_key.key_size}", SIGNATURE
    if isinstance(public_key, dh.DHPublicKey):
        return f"FFDH-{public_key.key_size}", KEY_ESTABLISHMENT
    return None


def _load(label: str, pem: bytes) -> tuple[str, object] | None:
    if label == "CERTIFICATE":
        return "certificate", x509.load_pem_x509_certificate(pem).public_key()
    if label in {"CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"}:
        return "certificate-request", x509.load_pem_x509_csr(pem).public_key()
    if label.endswith("PUBLIC KEY"):
        return "public-key", load_pem_public_key(pem)
    if label == "OPENSSH PRIVATE KEY":
        return "private-key", load_ssh_private_key(pem, None, **SIZE_ONLY).public_key()
    if label.endswith("PRIVATE KEY"):
        return "private-key", load_pem_private_key(pem, None, **SIZE_ONLY).public_key()
    return None


def _finding(file: str, line: int | None, kind: str, load) -> Finding | None:
    """Run one loader. A file that looks right but cannot be read is still reported."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", CryptographyDeprecationWarning)
            loaded = load()
            named = loaded and describe(loaded[1])
    except TypeError:  # raised when a password would be needed
        return Finding(file, line, kind, None, confidence="low", detail=LOCKED)
    except (ValueError, UnsupportedAlgorithm):
        return Finding(file, line, kind, None, confidence="low", detail="Could not be parsed")
    if not loaded:
        return None
    if not named:
        return Finding(file, line, loaded[0], None, confidence="low", detail="Unknown key type")
    name, use = named
    if loaded[0].startswith("certificate") and use == UNKNOWN:
        use = SIGNATURE
    return Finding(file, line, loaded[0], name, use)


def pem_blocks(data: bytes):
    """Yield (line, label, block) in one pass, so that many markers cost no extra time."""
    start, label, body = 0, None, []
    for number, raw in enumerate(data.splitlines(), 1):
        line = raw.strip()
        marker = PEM_LINE.fullmatch(line)
        if marker and marker[1] == b"BEGIN":
            start, label, body = number, marker[2], [line]
        elif marker and marker[2] == label:
            yield start, label.decode(), [*body, line]
            label = None
        elif label is not None:
            body.append(line)


def pem_findings(file: str, data: bytes) -> list[Finding]:
    found = []
    for line, label, block in pem_blocks(data):
        body = [part for part in block[1:-1] if part]
        if any(part.startswith(b"Proc-Type:") and b"ENCRYPTED" in part for part in body):
            found.append(Finding(file, line, "private-key", None, confidence="low", detail=LOCKED))
        elif body and all(BASE64_LINE.fullmatch(part) for part in body):
            pem = b"\n".join(block) + b"\n"
            kind = label.lower().replace(" ", "-")
            finding = _finding(file, line, kind, lambda lb=label, pm=pem: _load(lb, pm))
            found += [finding] if finding else []
    return found


def _ssh_findings(file: str, data: bytes) -> list[Finding]:
    found = []
    for number, line in enumerate(data.splitlines(), 1):
        match = None if line.lstrip().startswith(b"#") else SSH_KEY.search(line)
        if match:
            finding = _finding(
                file,
                number,
                "ssh-public-key",
                lambda key=match[1]: ("ssh-public-key", load_ssh_public_key(key)),
            )
            name = finding.algorithm
            found.append(Finding(file, number, finding.kind, name, SIGNATURE) if name else finding)
    return found


def _der_finding(file: str, data: bytes) -> Finding | None:
    loaders = (
        lambda: ("certificate", x509.load_der_x509_certificate(data).public_key()),
        lambda: ("certificate-request", x509.load_der_x509_csr(data).public_key()),
        lambda: ("public-key", load_der_public_key(data)),
        lambda: (
            "private-key",
            load_der_private_key(data, None, **SIZE_ONLY).public_key(),
        ),
    )
    results = [_finding(file, None, "der", load) for load in loaders]
    return next((r for r in results if r and r.algorithm), results[0])


def detect(file: str, data: bytes) -> list[Finding] | None:
    path = PurePosixPath(file)
    if path.suffix.lower() in KEYSTORE_SUFFIXES or data.startswith(JAVA_KEYSTORE):
        return [Finding(file, None, "keystore", None, confidence="low", detail=LOCKED)]
    if path.suffix.lower() in DER_SUFFIXES and data.startswith(b"0"):
        return [_der_finding(file, data)]
    if path.name in {"authorized_keys", "known_hosts"} or path.suffix == ".pub":
        return _ssh_findings(file, data) + pem_findings(file, data)
    if b"-----BEGIN " in data:
        return pem_findings(file, data)
    return None
