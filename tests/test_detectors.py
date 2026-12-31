"""Cases the sample estate does not contain."""

import base64
import re
import subprocess

import pytest
from cryptography.hazmat.primitives.asymmetric import dsa, ed25519, mlkem, rsa, x25519
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from pqc_readiness import algorithms, config, dependencies, keys, patterns, python_source


def facts(findings) -> set:
    return {(f.line, f.algorithm, f.use) for f in findings}


# Algorithm tables


def test_cipher_suites_agree_with_openssl():
    """OpenSSL is the reference for what each suite name means."""
    listed = subprocess.run(
        ["openssl", "ciphers", "-v", "-s", "-tls1_2", "ALL:@SECLEVEL=0"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.splitlines()
    compared = 0
    for line in listed:
        name = line.split()[0]
        suite = algorithms.tls12_suite(name)
        if suite is None:
            continue
        exchange, bulk = suite
        reference = re.search(r"Kx=(\S+).*Enc=(\w+)(?:/POLY1305)?\((\d+)\)\s+Mac=(\w+)", line)
        kx, encryption, bits, mac = reference.groups()
        assert {"RSA": "RSA", "ECDH": "ECDHE", "DH": "FFDH"}[kx] == exchange, line
        wanted = {
            "AESGCM": [f"AES-{bits}-GCM"],
            "AES": [f"AES-{bits}-CBC", f"HMAC-SHA-{mac.removeprefix('SHA')}"],
            "CHACHA20": ["ChaCha20-Poly1305"],
        }[encryption]
        assert bulk == wanted, line
        compared += 1
    assert compared >= 20


@pytest.mark.parametrize("name", ["HIGH", "!aNULL", "ECDHE+AESGCM", "PSK-AES128-CBC-SHA", "AES"])
def test_unknown_suite_names_are_not_guessed(name):
    assert algorithms.tls12_suite(name) is None


@pytest.mark.parametrize(
    ("algorithm", "vulnerable"),
    [
        ("RSA", True),
        ("EC-P-256", True),
        ("FFDH-2048", True),
        ("DSA-2048", True),
        ("X25519MLKEM768", False),
        ("SecP256r1MLKEM768", False),
        ("MLKEM768X25519", False),
        ("ML-KEM-768", False),
        ("ML-DSA-65", False),
        ("AES-256-GCM", False),
        ("SHA-256", False),
    ],
)
def test_vulnerable_families(algorithm, vulnerable):
    assert algorithms.is_quantum_vulnerable(algorithm) is vulnerable


# Configuration


def nginx(server: str, http: str = "") -> set:
    return facts(config.detect("nginx.conf", f"http {{ {http}\nserver {{ {server} }} }}".encode()))


def test_nginx_settings_are_inherited_and_overridden():
    inherited = "ssl_protocols TLSv1.3; ssl_ecdh_curve X25519;"
    assert nginx("listen 443 ssl;", inherited) == {(1, "X25519", "key-establishment")}
    override = "listen 443 ssl; ssl_ecdh_curve X25519MLKEM768;"
    assert nginx(override, inherited) == {(2, "X25519MLKEM768", "key-establishment")}


def test_nginx_without_tls_is_ignored():
    assert nginx("listen 80; ssl_ecdh_curve X25519;") == set()


def test_nginx_tls13_only_does_not_warn_about_static_rsa():
    assert nginx("listen 443 ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519;") == {
        (2, "X25519", "key-establishment")
    }


def test_nginx_cipher_rules_are_reported_as_unknown():
    settings = "ssl_protocols TLSv1.2; ssl_ciphers HIGH:!MD5; ssl_ecdh_curve X25519;"
    assert nginx(f"listen 443 ssl; {settings}") == {
        (2, "X25519", "key-establishment"),
        (2, None, "unknown"),
    }


def test_nginx_dhe_suite_is_finite_field_diffie_hellman():
    found = nginx("listen 443 ssl; ssl_protocols TLSv1.2; ssl_ciphers DHE-RSA-AES128-GCM-SHA256;")
    assert (2, "FFDH", "key-establishment") in found


@pytest.mark.parametrize("text", ["server { listen 443 ssl;", "server { } }", 'server { a "b; }'])
def test_broken_nginx_file_is_reported_not_ignored(text):
    found = config.detect("nginx.conf", text.encode())
    assert [f.algorithm for f in found] == [None]


def test_sshd_uses_the_first_value_and_reports_defaults():
    text = b"KexAlgorithms mlkem768x25519-sha256\nKexAlgorithms ecdh-sha2-nistp256\n"
    found = config.detect("sshd_config", text)
    assert facts(found) == {(1, "MLKEM768X25519", "key-establishment"), (None, None, "unknown")}
    assert "HostKeyAlgorithms" in found[-1].detail


def test_sshd_changes_to_the_default_list_are_reported_as_unknown():
    found = facts(config.detect("sshd_config", b"KexAlgorithms +diffie-hellman-group14-sha1"))
    assert {(1, None, "unknown"), (1, "FFDH-2048", "key-establishment")} <= found


@pytest.mark.parametrize("value", ["*P-256/?X25519", "p-256:x25519", "P-256 / X25519"])
def test_openssl_group_list_syntax(value):
    found = facts(config.detect("openssl.cnf", f"Groups = {value}".encode()))
    assert found == {(1, "EC-P-256", "key-establishment"), (1, "X25519", "key-establishment")}


HYBRID_FOUND = (3, "X25519MLKEM768", "key-establishment")
STILL_ALLOWED = (3, None, "unknown")


@pytest.mark.parametrize(
    ("before", "after", "warned"),
    [
        ("", "", True),
        ("MinProtocol = TLSv1.2", "", True),
        ("MinProtocol = TLSv1.3", "", False),
        ("", "MinProtocol = TLSv1.3", False),
        ("", "minprotocol=TLSv1.3 # comment", False),
        ("# MinProtocol = TLSv1.3", "", True),
        ("", "[other]\nMinProtocol = TLSv1.3", True),
        ("MinProtocol = TLSv1.3", "MinProtocol = TLSv1.2", True),
        ("", "MinProtocol = tlsv1.3", True),
    ],
)
def test_hybrid_groups_without_tls13_as_the_minimum(before, after, warned):
    text = f"[policy]\n{before}\nGroups = X25519MLKEM768\n{after}\n"
    found = config.detect("openssl.cnf", text.encode())
    assert facts(found) == ({HYBRID_FOUND, STILL_ALLOWED} if warned else {HYBRID_FOUND})
    details = [f.detail for f in found if not f.algorithm]
    assert details == [config.TLS12_ALLOWED] * warned


@pytest.mark.parametrize(
    "groups", ["X25519MLKEM768/X25519", "P-384", "DEFAULT", "X25519MLKEM768:odd"]
)
def test_no_extra_warning_when_the_group_list_already_shows_the_problem(groups):
    found = config.detect("openssl.cnf", f"Groups = {groups}".encode())
    assert config.TLS12_ALLOWED not in {f.detail for f in found}


# Keys


def private_pem(key, encryption=None, form=PrivateFormat.PKCS8) -> bytes:
    return key.private_bytes(Encoding.PEM, form, encryption or NoEncryption())


def test_several_keys_in_one_file_keep_their_lines():
    first = private_pem(ed25519.Ed25519PrivateKey.generate())
    second = private_pem(x25519.X25519PrivateKey.generate())
    found = keys.detect("bundle.pem", b"# keys\n" + first + second)
    assert facts(found) == {(2, "Ed25519", "signature"), (5, "X25519", "key-establishment")}


@pytest.mark.parametrize("form", [PrivateFormat.PKCS8, PrivateFormat.TraditionalOpenSSL])
def test_encrypted_private_key_is_reported_as_unknown(form):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = private_pem(key, BestAvailableEncryption(b"sample-only"), form)
    assert [(f.algorithm, f.detail) for f in keys.detect("a.key", pem)] == [(None, keys.LOCKED)]


@pytest.mark.filterwarnings("ignore:DSA is deprecated")
def test_other_key_types():
    kem = mlkem.MLKEM768PrivateKey.generate().public_key()
    pem = kem.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    assert facts(keys.detect("a.pub", pem)) == {(1, "ML-KEM-768", "key-establishment")}
    ssh = private_pem(ed25519.Ed25519PrivateKey.generate(), form=PrivateFormat.OpenSSH)
    assert facts(keys.detect("id", ssh)) == {(1, "Ed25519", "signature")}
    old = dsa.generate_private_key(key_size=2048)
    assert facts(keys.detect("old.pem", private_pem(old))) == {(1, "DSA-2048", "signature")}


def test_unsupported_key_is_reported_as_unknown():
    """An ML-KEM-512 public key: the library does not support that size."""
    der = subprocess.run(
        ["openssl", "asn1parse", "-genconf", "/dev/stdin", "-noout", "-out", "/dev/stdout"],
        input=b"asn1=SEQUENCE:k\n[k]\na=SEQUENCE:i\nb=FORMAT:HEX,BITSTRING:00\n"
        b"[i]\no=OID:2.16.840.1.101.3.4.4.1\n",
        capture_output=True,
        check=True,
    ).stdout
    pem = b"-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(der) + b"\n-----END PUBLIC KEY-----\n"
    assert facts(keys.detect("a.pem", pem)) == {(1, None, "unknown")}


def test_java_keystore_is_recognised_by_content():
    assert facts(keys.detect("store", b"\xfe\xed\xfe\xed rest")) == {(None, None, "unknown")}


# Source code

RSA = "from cryptography.hazmat.primitives.asymmetric import rsa, padding\n"
KEY = "k = rsa.generate_private_key(65537, 2048)\n"


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        (RSA + KEY, (2, "RSA-2048", "unknown")),
        (RSA + KEY + "padding.PSS()", (2, "RSA-2048", "signature")),
        (RSA + KEY + "padding.PSS()\npadding.OAEP()", (2, "RSA-2048", "unknown")),
        (RSA + "k = rsa.generate_private_key(65537, size)", (2, "RSA", "unknown")),
        ("import hashlib as h\nh.md5(b'')", (2, "MD5", "hash")),
        ("from hashlib import sha1 as s\ns()", (2, "SHA-1", "hash")),
        ("from Crypto.PublicKey import RSA\nRSA.generate(1024)", (2, "RSA-1024", "unknown")),
        (
            "from cryptography.hazmat.primitives.asymmetric import mlkem\n"
            "mlkem.MLKEM768PrivateKey.generate()",
            (2, "ML-KEM-768", "key-establishment"),
        ),
    ],
)
def test_python_calls(code, expected):
    assert facts(python_source.detect("a.py", code.encode())) == {expected}


@pytest.mark.parametrize(
    "code",
    [
        "rsa.generate_private_key(65537, 2048)",  # not imported
        "from .local import rsa\nrsa.generate_private_key(65537, 2048)",
        '"""rsa.generate_private_key(65537, 2048)"""',
        "def sha256(): pass\nsha256()",
    ],
)
def test_python_look_alikes_are_ignored(code):
    assert python_source.detect("a.py", code.encode()) == []


def test_python_file_that_cannot_be_parsed_is_reported():
    assert facts(python_source.detect("a.py", b"def (")) == {(None, None, "unknown")}


@pytest.mark.parametrize(
    ("file", "code", "expected"),
    [
        ("a.go", "rsa.GenerateKey(rand.Reader, 3072)", {(1, "RSA-3072", "unknown")}),
        ("a.go", "x := ecdh.X25519()", {(1, "X25519", "key-establishment")}),
        ("a.go", "/* a\n b */ mlkem.GenerateKey768()", {(2, "ML-KEM-768", "key-establishment")}),
        ("a.go", "// rsa.GenerateKey(rand.Reader, 3072)", set()),
        ("A.java", 'Signature.getInstance("SHA256withECDSA")', {(1, "EC", "signature")}),
        ("A.java", 'Cipher.getInstance("AES/GCM/NoPadding")', {(1, "AES-GCM", "encryption")}),
        ("a.js", "const u = 'http://x'; createSign('RSA-SHA256')", {(1, "RSA", "signature")}),
        ("a.js", "// createSign('RSA-SHA256')", set()),
    ],
)
def test_other_languages(file, code, expected):
    found = patterns.detect(file, code.encode())
    assert facts(found) == expected
    assert all(f.confidence == "low" for f in found)


@pytest.mark.parametrize(
    ("file", "text", "line"),
    [
        ("requirements-prod.txt", "flask==3\nPyJWT[crypto]>=2\n", 2),
        ("go.mod", "require (\n\tgithub.com/golang-jwt/jwt/v5 v5.2.0\n)", 2),
        ("package.json", '{\n"devDependencies": {\n"elliptic": "6"}}', 3),
    ],
)
def test_dependency_manifests(file, text, line):
    assert facts(dependencies.detect(file, text.encode())) == {(line, None, "unknown")}


def test_broken_package_json_is_reported():
    assert facts(dependencies.detect("package.json", b"{")) == {(None, None, "unknown")}
