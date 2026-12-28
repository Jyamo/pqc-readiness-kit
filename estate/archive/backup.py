"""Encrypt customer records that must stay confidential for decades."""

import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def new_archive_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def encrypt(public_key, record: bytes) -> tuple[bytes, bytes, bytes]:
    data_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    wrapped = public_key.encrypt(
        data_key,
        padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None),
    )
    return wrapped, nonce, AESGCM(data_key).encrypt(nonce, record, None)


if __name__ == "__main__":
    print(
        new_archive_key()
        .public_key()
        .public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        .decode()
    )
