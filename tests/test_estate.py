"""Check the ground truth against the estate without using the scanner.

Keys and certificates are read with the OpenSSL command line. Every planted
program is run, and OpenSSL reads the key it creates. Configuration files are
compared by exact line only: they are not loaded into nginx or sshd.
"""

import base64
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import prepare_estate
import pytest
import yaml

ESTATE = Path(__file__).parent.parent / "estate"
TRUTH = yaml.safe_load((ESTATE / "ground-truth.yaml").read_text(encoding="utf-8"))
PLANTS = {plant["id"]: plant for plant in TRUTH["plants"]}
ENTRIES = [*TRUTH["plants"], *TRUTH["decoys"]]
NOT_SAMPLES = {"ground-truth.yaml", "README.md"}

# Words that show a file talks about one of these algorithm families.
FAMILIES = {
    "RSA": r"\brsa|RSA",
    "EC": r"\bECDH?(?:SA)?\b|\becdsa\b|\bec\.|elliptic|prime256v1|nistp|secp\d|SECP|\bP-\d{3}\b",
    "DH": r"(?i)diffie-hellman|ffdh|dhparam|\bdhe?\b",
    "X25519": r"(?i)x25519|curve25519",
    "Ed25519": r"(?i)ed25519",
    "AES": r"AES",
    "ML-KEM": r"(?i)ml-?kem",
    "ML-DSA": r"(?i)ml-?dsa",
}


@pytest.fixture(scope="session")
def estate(tmp_path_factory) -> Path:
    return prepare_estate.prepare(tmp_path_factory.mktemp("estate") / "copy")


def run(*command: str, stdin: bytes = b"", cwd: Path | None = None, **env: str) -> bytes:
    if shutil.which(command[0]) is None:
        if os.environ.get("CI"):
            pytest.fail(f"{command[0]} is missing, so this plant cannot be checked")
        pytest.skip(f"{command[0]} is not installed")
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", **env}
    result = subprocess.run(
        command, input=stdin, cwd=cwd, env=env, capture_output=True, check=False
    )
    assert result.returncode == 0, result.stderr.decode()
    return result.stdout


def key_name(text: str) -> str:
    """Name the first key in OpenSSL's text output."""
    if "X25519" in text:
        return "X25519"
    if curve := re.search(r"NIST CURVE: (P-\d+)", text):
        return f"EC-{curve[1]}"
    bits = re.search(r"(?:Public|Private)-Key: \((\d+) bit", text)
    assert bits and re.search(r"(?i)\bmodulus:", text), text[:300]
    return f"RSA-{bits[1]}"


def openssl_text(kind: str, *options: str, stdin: bytes = b"") -> str:
    return run("openssl", kind, "-noout", "-text", *options, stdin=stdin).decode()


@pytest.mark.parametrize(
    ("plant", "command"),
    [("P01", "x509"), ("P02", "x509"), ("P03", "req"), ("P07", "pkey"), ("P08", "pkey")],
)
def test_certificates_and_keys(estate, plant, command):
    path = estate / PLANTS[plant]["file"]
    assert [key_name(openssl_text(command, "-in", str(path)))] == PLANTS[plant]["algorithms"]


@pytest.mark.parametrize(
    ("plant", "command", "env"),
    [
        ("P14", (sys.executable, "orders/tokens.py"), {}),
        ("P15", (sys.executable, "archive/backup.py"), {}),
        ("P18", ("go", "run", "build/sign.go"), {"GOFLAGS": "-mod=mod", "GOTOOLCHAIN": "local"}),
        ("P19", ("java", "build/Release.java"), {}),
        ("P20", ("node", "web/session.js"), {}),
        ("P26", (sys.executable, "orders/partner_keys.py"), {"PARTNER_KEY_TYPE": "X25519"}),
        ("P27", (sys.executable, "batch/tokens.pyc"), {}),
    ],
)
def test_programs_create_the_key_they_are_listed_with(estate, plant, command, env):
    public_key = run(*command, cwd=estate, **env)
    text = openssl_text("pkey", "-pubin", stdin=public_key)
    assert [key_name(text)] == PLANTS[plant]["algorithms"]


def test_archive_really_encrypts_with_the_listed_algorithms(estate):
    """P16: a 256-bit AES-GCM key, wrapped with the RSA key."""
    check = """
import backup
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
key = backup.new_archive_key()
wrapped, nonce, data = backup.encrypt(key.public_key(), b"record")
data_key = key.decrypt(wrapped, padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None))
assert AESGCM(data_key).decrypt(nonce, data, None) == b"record"
print(len(data_key) * 8)
"""
    assert run(sys.executable, "-c", check, cwd=estate / "archive").strip() == b"256"


@pytest.mark.parametrize("plant", ["P04", "P05"])
def test_ssh_keys(plant):
    """Read the key's own length-prefixed fields; no library is involved."""
    entry = PLANTS[plant]
    line = (ESTATE / entry["file"]).read_text(encoding="utf-8").splitlines()[entry["line"] - 1]
    data, fields = base64.b64decode(line.split()[1]), []
    while data:
        size = int.from_bytes(data[:4])
        fields.append(data[4 : 4 + size])
        data = data[4 + size :]
    if fields[0] == b"ssh-rsa":
        found = f"RSA-{int.from_bytes(fields[2]).bit_length()}"
    else:
        found = {b"ssh-ed25519": "Ed25519"}[fields[0]]
    assert [found] == entry["algorithms"]


def test_ml_dsa_key(estate):
    """The object identifier is the one registered for ML-DSA-65; its keys are 1952 bytes."""
    text = run("openssl", "asn1parse", "-in", str(estate / PLANTS["P06"]["file"])).decode()
    assert "2.16.840.1.101.3.4.3.18" in text or "ML-DSA-65" in text
    assert re.search(r"l=1953 prim: BIT STRING", text)


def test_archive_portal_cipher_is_static_rsa():
    """P32 and P33: OpenSSL itself says what the configured cipher does."""
    line = PLANTS["P32"]["line"] - 1
    lines = (ESTATE / PLANTS["P32"]["file"]).read_text(encoding="utf-8").splitlines()
    cipher = lines[line].split()[1].rstrip(";")
    listed = run("openssl", "ciphers", "-v", "-s", "-tls1_2", cipher).decode().splitlines()
    assert len(listed) == 1
    # Kx=RSA is key transport under the server key. Ephemeral suites say ECDH or DH.
    assert re.search(r"Kx=RSA\s+Au=RSA\s+Enc=AES\(256\)\s+Mac=SHA1", listed[0])


def test_storefront_may_fall_back_to_static_rsa():
    """P34: the storefront sets no ciphers, and nginx's own default list has static RSA."""
    config = (ESTATE / PLANTS["P34"]["file"]).read_text(encoding="utf-8")
    assert "TLSv1.2" in config
    assert "ssl_ciphers" not in config
    # NGX_DEFAULT_CIPHERS in nginx's src/http/modules/ngx_http_ssl_module.c
    default = "HIGH:!aNULL:!MD5"
    listed = run("openssl", "ciphers", "-v", "-s", "-tls1_2", default).decode()
    assert re.search(r"Kx=RSA\s+Au=RSA", listed)


def test_keystore_holds_the_listed_key_and_is_encrypted(estate):
    path = str(estate / PLANTS["P24"]["file"])
    key = run("openssl", "pkcs12", "-in", path, "-passin", "pass:sample-only", "-nodes", "-nocerts")
    assert [key_name(openssl_text("pkey", stdin=key))] == PLANTS["P24"]["algorithms"]
    wrong = ["openssl", "pkcs12", "-in", path, "-passin", "pass:wrong", "-nodes"]
    assert subprocess.run(wrong, capture_output=True, check=False).returncode != 0


def test_encrypted_file_uses_rsa_key_transport(estate):
    path = str(estate / PLANTS["P28"]["file"])
    text = run("openssl", "cms", "-cmsout", "-print", "-noout", "-inform", "DER", "-in", path)
    assert b"rsaEncryption" in text
    # It is encrypted to the storefront certificate, so P01 gives the key size.
    assert PLANTS["P28"]["algorithms"] == PLANTS["P01"]["algorithms"]


@pytest.mark.parametrize("entry", [e for e in ENTRIES if "line" in e], ids=lambda e: e["id"])
def test_listed_line_holds_the_listed_text(entry):
    lines = (ESTATE / entry["file"]).read_text(encoding="utf-8").splitlines()
    assert entry["match"] in lines[entry["line"] - 1]


def test_entries_are_complete_and_consistent():
    ids = [entry["id"] for entry in ENTRIES]
    assert len(ids) == len(set(ids))
    for plant in TRUTH["plants"]:
        assert plant["expect"] in {"found", "partial", "missed"}, plant["id"]
        assert plant["quantum_vulnerable"] in {True, False, "unknown"}, plant["id"]
        if plant["expect"] == "found":
            assert plant["algorithms"] and plant["use"], plant["id"]
        else:
            assert plant["reason"], plant["id"]
        if plant["expect"] != "missed":
            assert plant["confidence"] in {"high", "low"}, plant["id"]


def test_every_file_is_listed_and_every_listed_file_exists(estate):
    present = {p.relative_to(estate).as_posix() for p in estate.rglob("*") if p.is_file()}
    assert present - NOT_SAMPLES == {entry["file"] for entry in ENTRIES}


def families_in(text: str) -> set[str]:
    return {name for name, pattern in FAMILIES.items() if re.search(pattern, text)}


def declared_families(file: str) -> set[str]:
    declared = set()
    for entry in ENTRIES:
        if entry["file"] == file:
            names = " ".join([*entry.get("algorithms", []), *entry.get("mentions", [])])
            declared |= families_in(names) | set(entry.get("mentions", []))
            declared |= {"EC"} if "EC-P" in names else set()
    return declared


@pytest.mark.parametrize("file", sorted({e["file"] for e in ENTRIES if not e.get("generated")}))
def test_no_algorithm_is_mentioned_without_being_listed(file):
    text = (ESTATE / file).read_text(encoding="utf-8")
    if "-----BEGIN" in text or file.endswith("authorized_keys"):
        text = re.sub(r"[A-Za-z0-9+/=]{40,}", "", text)  # ignore encoded data
    # The run-time choice names no algorithm, which is the point of that sample.
    assert families_in(text) <= declared_families(file)


def test_hashes_in_python_samples_are_listed():
    used = {
        (path.relative_to(ESTATE).as_posix(), number)
        for path in ESTATE.rglob("*.py")
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if "hashes.SHA" in line
    }
    listed = {(p["file"], p["line"]) for p in TRUTH["plants"] if p["algorithms"] == ["SHA-256"]}
    assert used == listed


def test_no_private_key_is_committed():
    for path in ESTATE.rglob("*"):
        if path.is_file():
            assert b"PRIVATE KEY-----" not in path.read_bytes(), path


def test_generator_refuses_to_overwrite(tmp_path):
    (tmp_path / "file").write_text("keep", encoding="utf-8")
    with pytest.raises(SystemExit):
        prepare_estate.prepare(tmp_path)
