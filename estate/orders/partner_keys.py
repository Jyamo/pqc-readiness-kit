"""Create a key of the type a partner asks for. The type is known only at run time."""

import importlib
import os

from cryptography.hazmat.primitives import serialization


def new_key():
    name = os.environ["PARTNER_KEY_TYPE"]
    module = importlib.import_module("cryptography.hazmat.primitives.asymmetric." + name.lower())
    return getattr(module, name + "PrivateKey").generate()


if __name__ == "__main__":
    print(
        new_key()
        .public_key()
        .public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        .decode()
    )
