"""Show what each TLS policy accepts, using OpenSSL's test server and client.

python demo/tls_demo.py --openssl <OpenSSL 3.5 or later>
python demo/tls_demo.py --openssl <OpenSSL 3.5 or later> --report-only

Everything runs on this machine, with a certificate made for the occasion. The
server is always started with the same command. Only its policy file changes.
"""

import argparse
import contextlib
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import wire

HERE = Path(__file__).resolve().parent
POLICIES = [*sorted(HERE.glob("policies/*.cnf")), *sorted(HERE.glob("mistakes/*.cnf"))]
PREFERRED = HERE / "policies/2-hybrid-preferred.cnf"
REQUIRED = HERE / "policies/3-hybrid-required.cnf"
MESSAGE = "record me"
GROUPS = {0x11EC: "X25519MLKEM768", 0x001D: "X25519", 0x0017: "P-256"}
ALERTS = {40: "handshake failure", 70: "protocol version"}


@dataclass(frozen=True)
class Client:
    name: str
    options: tuple[str, ...] = ()
    policy: Path | None = None


CLIENTS = [
    Client("Modern: offers hybrid", ("-groups", "X25519MLKEM768:X25519")),
    Client("Cautious: supports hybrid, offers X25519 first", ("-groups", "*X25519:X25519MLKEM768")),
    Client("Classical, TLS 1.3", ("-tls1_3", "-groups", "X25519:P-256")),
    Client("Old, TLS 1.2", ("-tls1_2",)),
    Client("Old, TLS 1.2 with static RSA", ("-tls1_2", "-cipher", "kRSA")),
    Client("Strict: uses policy 3 itself", policy=REQUIRED),
]


@dataclass
class Connection:
    echoed: bool  # the message went through the encrypted connection and came back
    reported: str  # what the OpenSSL client printed
    client_bytes: bytes
    server_bytes: bytes

    @property
    def result(self) -> str:
        """Describe the outcome from the recorded bytes, not from OpenSSL's output."""
        seen = wire.answer(self.server_bytes)
        if seen.alert is not None:
            return f"Refused ({ALERTS.get(seen.alert, seen.alert)})"
        if seen.version == 0x0304:
            retry = ", after a retry" if seen.retried else ""
            return GROUPS.get(seen.group, hex(seen.group)) + retry
        if seen.group is not None:
            return f"{GROUPS.get(seen.group, hex(seen.group))}, TLS 1.2"
        return "Finite-field DH, TLS 1.2" if seen.ephemeral else "Static RSA, TLS 1.2"


def environment(policy: Path | None) -> dict[str, str]:
    return {**os.environ, "OPENSSL_CONF": str(policy or os.devnull)}


def make_certificate(openssl: Path, folder: Path) -> None:
    """A classical RSA certificate. The demo does not make authentication post-quantum."""
    subprocess.run(  # noqa: S603 - fixed arguments, no shell
        [openssl, "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "1"]
        + ["-subj", "/CN=localhost", "-keyout", folder / "key.pem", "-out", folder / "cert.pem"],
        env=environment(None),
        capture_output=True,
        check=True,
    )


@contextlib.contextmanager
def server(openssl: Path, folder: Path, policy: Path) -> Iterator[int]:
    """Start the server under one policy and yield its port. It sends each line back reversed."""
    log = folder / "server.log"
    with log.open("wb") as output:
        process = subprocess.Popen(  # noqa: S603 - fixed arguments, no shell
            [openssl, "s_server", "-accept", "127.0.0.1:0", "-rev"]
            + ["-key", folder / "key.pem", "-cert", folder / "cert.pem"],
            env=environment(policy),
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=subprocess.STDOUT,
        )
    try:
        yield _port(process, log)
    finally:
        process.kill()
        process.wait()


def _port(process: subprocess.Popen, log: Path) -> int:
    for _ in range(200):
        for line in log.read_text(errors="replace").splitlines():
            if line.startswith("ACCEPT 127.0.0.1:"):
                return int(line.rpartition(":")[2])
        if process.poll() is not None:
            break
        time.sleep(0.05)
    raise RuntimeError(f"server did not start: {log.read_text(errors='replace')}")


class Recorder:
    """Pass one connection through to the server and keep a copy, as an eavesdropper would."""

    def __init__(self, server_port: int):
        self.server_port = server_port
        self.client_bytes, self.server_bytes = bytearray(), bytearray()
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.listener.settimeout(10)
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        with (
            self.listener,
            self.listener.accept()[0] as client,
            socket.create_connection(("127.0.0.1", self.server_port), 10) as upstream,
        ):
            back = threading.Thread(
                target=self._copy, args=(upstream, client, self.server_bytes), daemon=True
            )
            back.start()
            self._copy(client, upstream, self.client_bytes)
            back.join(10)

    @staticmethod
    def _copy(source: socket.socket, target: socket.socket, record: bytearray) -> None:
        with contextlib.suppress(OSError):
            while data := source.recv(65536):
                record += data
                target.sendall(data)
        with contextlib.suppress(OSError):
            target.shutdown(socket.SHUT_WR)


def connect(openssl: Path, port: int, client: Client) -> Connection:
    """Connect through the recorder, send one line and wait for it to come back."""
    recorder = Recorder(port)
    process = subprocess.Popen(  # noqa: S603 - fixed arguments, no shell
        [openssl, "s_client", "-connect", f"127.0.0.1:{recorder.port}", *client.options],
        env=environment(client.policy),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    timer = threading.Timer(15, process.kill)
    timer.start()
    lines, echoed = [], False
    try:
        with contextlib.suppress(BrokenPipeError):
            process.stdin.write(MESSAGE + "\n")
            process.stdin.flush()
        for line in process.stdout:
            lines.append(line)
            if line.strip() == MESSAGE[::-1]:
                echoed = True
                break
    finally:
        with contextlib.suppress(BrokenPipeError):
            process.stdin.close()
        lines += process.stdout.readlines()
        process.wait()
        timer.cancel()
        recorder.thread.join(10)
    return Connection(
        echoed, "".join(lines), bytes(recorder.client_bytes), bytes(recorder.server_bytes)
    )


def would_be_refused(connection: Connection) -> bool:
    """Judge one recorded connection against policy 3: hybrid group and TLS 1.3.

    It asks what the connection used. Run it under policy 2, where a client that
    supports hybrid always gets it. A connection that was already refused used nothing.
    """
    seen = wire.answer(connection.server_bytes)
    if seen.alert is not None:
        return False
    return seen.version != 0x0304 or seen.group != wire.X25519MLKEM768


def report(connections: dict[str, Connection]) -> str:
    """List what policy 3 would refuse. Nothing is blocked."""
    lines = [
        f"- {name}: used {connection.result}. Would be refused under policy 3"
        for name, connection in connections.items()
        if would_be_refused(connection)
    ]
    summary = f"{len(lines)} of {len(connections)} connections would be refused under policy 3."
    return "\n".join([*lines, "", summary] if lines else [summary])


def run_all(openssl: Path, policies: list[Path] = POLICIES) -> dict[tuple[str, str], Connection]:
    results = {}
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        make_certificate(openssl, folder)
        for policy in policies:
            with server(openssl, folder, policy) as port:
                for client in CLIENTS:
                    results[policy.stem, client.name] = connect(openssl, port, client)
    return results


def table(results: dict[tuple[str, str], Connection]) -> str:
    stems = [policy.stem for policy in POLICIES]
    lines = ["| Client | " + " | ".join(f"`{stem}`" for stem in stems) + " |"]
    lines.append("|---" * (len(stems) + 1) + "|")
    for client in CLIENTS:
        cells = [results[stem, client.name].result for stem in stems]
        lines.append(f"| {client.name} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--openssl", type=Path, required=True, help="OpenSSL 3.5 or later")
    parser.add_argument(
        "--report-only",
        action="store_true",
        help="run policy 2 and list the connections that policy 3 would refuse",
    )
    options = parser.parse_args()
    version = subprocess.run(  # noqa: S603 - fixed arguments, no shell
        [options.openssl, "list", "-tls1_3", "-tls-groups"],
        env=environment(None),
        capture_output=True,
        text=True,
        check=False,
    )
    if "X25519MLKEM768" not in version.stdout:
        print("error: this OpenSSL has no X25519MLKEM768. Use 3.5 or later", file=sys.stderr)
        return 2
    if options.report_only:
        results = run_all(options.openssl, [PREFERRED])
        print(report({name: connection for (_, name), connection in results.items()}))
    else:
        print(table(run_all(options.openssl)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
