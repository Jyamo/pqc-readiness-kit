"""Copy the sample estate and add the items that are never committed.

    python tools/prepare_estate.py <empty or new directory>

Private keys, an encrypted keystore, compiled code and an encrypted file are made
fresh each time. The keys are samples: they protect nothing.
"""

import py_compile
import shutil
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    NoEncryption,
    PrivateFormat,
    pkcs7,
    pkcs12,
)

ESTATE = Path(__file__).resolve().parent.parent / "estate"


def prepare(destination: Path) -> Path:
    if destination.exists() and any(destination.iterdir()):
        raise SystemExit(f"{destination} is not empty")
    shutil.copytree(ESTATE, destination, dirs_exist_ok=True)
    batch = destination / "batch"
    batch.mkdir()

    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ec_key = ec.generate_private_key(ec.SECP384R1())
    for name, key in (("legacy-batch.key", rsa_key), ("partner-upload.key", ec_key)):
        path = batch / name
        path.touch(mode=0o600)
        path.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))

    keystore = pkcs12.serialize_key_and_certificates(
        b"batch", rsa_key, None, None, BestAvailableEncryption(b"sample-only")
    )
    (batch / "keystore.p12").write_bytes(keystore)

    py_compile.compile(
        str(destination / "orders/tokens.py"), cfile=str(batch / "tokens.pyc"), doraise=True
    )

    # Nobody can decrypt this: the private key for the certificate was discarded.
    recipient = x509.load_pem_x509_certificate(
        (destination / "web/certs/storefront.crt").read_bytes()
    )
    records = pkcs7.PKCS7EnvelopeBuilder().set_data(b"sample records").add_recipient(recipient)
    (destination / "archive/2019-records.bin").write_bytes(records.encrypt(Encoding.DER, []))
    return destination


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    print(prepare(Path(sys.argv[1])))
