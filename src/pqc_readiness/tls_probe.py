"""Ask one TLS endpoint what it accepts, using the OpenSSL command line.

Four offers are made. Each offers one kind of key exchange only, so an accepted
offer proves that the endpoint allows that kind. The result names the algorithm
the endpoint chose, not everything it would accept. TLS 1.1 and older are not
tried. A lost connection is an error, never a refusal.
"""

import ipaddress
import os
import re
import socket
import subprocess
from pathlib import Path

from .algorithms import TLS_GROUPS
from .keys import pem_findings
from .model import KEY_ESTABLISHMENT, Finding

HYBRID = "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024"
OFFERS = {
    "hybrid, TLS 1.3": ["-tls1_3", "-groups", HYBRID],
    "classical, TLS 1.3": ["-tls1_3", "-groups", "X25519:P-256:P-384:P-521"],
    "ephemeral, TLS 1.2": ["-tls1_2", "-cipher", "ECDHE:DHE:@SECLEVEL=0"],
    "static RSA, TLS 1.2": ["-tls1_2", "-cipher", "kRSA:@SECLEVEL=0"],
}


class ProbeError(Exception):
    """The endpoint was not probed, so nothing can be said about it."""


def run(openssl: Path, *arguments: str) -> str:
    try:
        result = subprocess.run(  # noqa: S603 - fixed arguments, no shell
            [str(openssl), *arguments],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env={**os.environ, "OPENSSL_CONF": os.devnull},
            timeout=15,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise ProbeError("no answer within 15 seconds") from error
    return result.stdout.decode("utf-8", errors="replace")


def address(host: str, port: int, allow_remote: bool) -> str:
    """Resolve once and connect to that address, so the check cannot be bypassed."""
    try:
        found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)[0][4][0]
    except OSError as error:
        raise ProbeError(f"{host} could not be resolved") from error
    if not ipaddress.ip_address(found.split("%")[0]).is_loopback and not allow_remote:
        raise ProbeError(f"{host} is not this machine. Probe other systems only with permission")
    return f"[{found}]:{port}" if ":" in found else f"{found}:{port}"


def chosen(output: str) -> str | None:
    """Name the key exchange in s_client's output, or None if the offer was refused."""
    cipher = re.search(r"^New, (\S+), Cipher is (\S+)", output, re.MULTILINE)
    if not cipher or cipher[2] == "(NONE)":
        return None
    if group := re.search(r"^Negotiated TLS1\.3 group: (\S+)", output, re.MULTILINE):
        return TLS_GROUPS.get(group[1].lower(), group[1])
    if key := re.search(r"^Peer Temp Key: (?:ECDH, )?(\w+)(?:, (\d+) bits)?", output, re.MULTILINE):
        return f"FFDH-{key[2]}" if key[1] == "DH" else TLS_GROUPS.get(key[1].lower(), key[1])
    return "RSA"


def probe(host: str, port: int, openssl: Path, allow_remote: bool = False) -> list[Finding]:
    target = address(host, port, allow_remote)
    if "X25519MLKEM768" not in run(openssl, "list", "-tls1_3", "-tls-groups"):
        raise ProbeError(f"{openssl} has no hybrid groups. OpenSSL 3.5 or later is needed")
    name = f"tls://{host}:{port}"
    found, certificates = [], []
    for offer, options in OFFERS.items():
        output = run(openssl, "s_client", "-connect", target, "-servername", host, *options)
        if not re.search(r"^CONNECTED\(", output, re.MULTILINE):
            raise ProbeError(f"{name} did not answer the offer: {offer}")
        algorithm = chosen(output)
        if algorithm:
            detail = f"Accepted offer: {offer}"
            found.append(
                Finding(name, None, "endpoint", algorithm, KEY_ESTABLISHMENT, detail=detail)
            )
            certificates += pem_findings(name, output.encode())
    if not found:
        raise ProbeError(f"{name} accepted none of the offers")
    unique = {(item.algorithm, item.use): item for item in certificates}
    return found + [
        Finding(name, None, "endpoint", item.algorithm, item.use, detail="Certificate")
        for item in unique.values()
    ]
