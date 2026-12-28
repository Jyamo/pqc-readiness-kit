"""Sign order tokens."""

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def new_key():
    return ec.generate_private_key(ec.SECP256R1())


def sign(key, token: bytes) -> bytes:
    return key.sign(token, ec.ECDSA(hashes.SHA256()))


if __name__ == "__main__":
    print(
        new_key()
        .public_key()
        .public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        .decode()
    )
