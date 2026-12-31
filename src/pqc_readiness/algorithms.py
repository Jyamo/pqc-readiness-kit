"""Names used by TLS, SSH and OpenSSL, and what they mean.

A name that is not in these tables is reported as unknown. It is never guessed.
"""

import re

# Public-key families that a large quantum computer could break (IR 8547, tables 2 and 4).
VULNERABLE_FAMILIES = {"RSA", "DSA", "EC", "FFDH", "X25519", "X448", "Ed25519", "Ed448"}


def is_quantum_vulnerable(algorithm: str) -> bool:
    """Hybrids such as X25519MLKEM768 are one name here, so they are not vulnerable."""
    return algorithm.split("-")[0] in VULNERABLE_FAMILIES


TLS_GROUPS = {
    "x25519": "X25519",
    "x448": "X448",
    "prime256v1": "EC-P-256",
    "secp256r1": "EC-P-256",
    "p-256": "EC-P-256",
    "secp384r1": "EC-P-384",
    "p-384": "EC-P-384",
    "secp521r1": "EC-P-521",
    "p-521": "EC-P-521",
    "ffdhe2048": "FFDH-2048",
    "ffdhe3072": "FFDH-3072",
    "ffdhe4096": "FFDH-4096",
    "ffdhe6144": "FFDH-6144",
    "ffdhe8192": "FFDH-8192",
    "x25519mlkem768": "X25519MLKEM768",
    "secp256r1mlkem768": "SecP256r1MLKEM768",
    "secp384r1mlkem1024": "SecP384r1MLKEM1024",
    "mlkem512": "ML-KEM-512",
    "mlkem768": "ML-KEM-768",
    "mlkem1024": "ML-KEM-1024",
}

SSH_KEY_EXCHANGE = {
    "curve25519-sha256": "X25519",
    "curve25519-sha256@libssh.org": "X25519",
    "ecdh-sha2-nistp256": "EC-P-256",
    "ecdh-sha2-nistp384": "EC-P-384",
    "ecdh-sha2-nistp521": "EC-P-521",
    "diffie-hellman-group1-sha1": "FFDH-1024",
    "diffie-hellman-group14-sha1": "FFDH-2048",
    "diffie-hellman-group14-sha256": "FFDH-2048",
    "diffie-hellman-group16-sha512": "FFDH-4096",
    "diffie-hellman-group18-sha512": "FFDH-8192",
    "diffie-hellman-group-exchange-sha1": "FFDH",
    "diffie-hellman-group-exchange-sha256": "FFDH",
    "mlkem768x25519-sha256": "MLKEM768X25519",
    "sntrup761x25519-sha512": "SNTRUP761X25519",
    "sntrup761x25519-sha512@openssh.com": "SNTRUP761X25519",
}

SSH_HOST_KEYS = {
    "ssh-rsa": "RSA",
    "rsa-sha2-256": "RSA",
    "rsa-sha2-512": "RSA",
    "ecdsa-sha2-nistp256": "EC-P-256",
    "ecdsa-sha2-nistp384": "EC-P-384",
    "ecdsa-sha2-nistp521": "EC-P-521",
    "ssh-ed25519": "Ed25519",
}

SUITE = re.compile(
    r"(?P<kx>ECDHE-(?:RSA|ECDSA)-|DHE-RSA-)?"
    r"(?:AES(?P<bits>128|256)-(?:(?P<gcm>GCM)-SHA(?:256|384)|SHA(?P<mac>256|384)?)"
    r"|(?P<chacha>CHACHA20-POLY1305))"
)


def tls12_suite(name: str) -> tuple[str, list[str]] | None:
    """Split an OpenSSL cipher suite name into its key exchange and bulk algorithms.

    The key exchange is "RSA" (static, no forward secrecy), "ECDHE" or "FFDH".
    """
    match = SUITE.fullmatch(name)
    if not match or (match["chacha"] and not match["kx"]):
        return None
    prefix = match["kx"] or ""
    exchange = "ECDHE" if prefix.startswith("ECDHE") else "FFDH" if prefix else "RSA"
    if match["chacha"]:
        return exchange, ["ChaCha20-Poly1305"]
    if match["gcm"]:
        return exchange, [f"AES-{match['bits']}-GCM"]
    return exchange, [f"AES-{match['bits']}-CBC", f"HMAC-SHA-{match['mac'] or 1}"]
