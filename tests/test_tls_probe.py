"""Probe live TLS servers on this machine. The servers are OpenSSL's s_server."""

import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

import coverage_report
import pytest

from pqc_readiness import __main__ as cli
from pqc_readiness import tls_probe
from pqc_readiness.algorithms import is_quantum_vulnerable

ENDPOINTS = coverage_report.load_truth()["endpoints"]
KEYS = {
    "RSA-2048": ["-newkey", "rsa:2048"],
    "EC-P-256": ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"],
}


@pytest.fixture(scope="session")
def openssl() -> Path:
    path = os.environ.get("OPENSSL35")
    if not path:
        if os.environ.get("CI"):
            pytest.fail("OPENSSL35 is not set, so the TLS probe cannot be tested")
        pytest.skip("set OPENSSL35 to an OpenSSL 3.5 or later program")
    return Path(path)


@pytest.fixture
def serve(openssl, tmp_path):
    """Start a server with the given key and options, and return its port."""
    servers = []

    def start(certificate: str, options: list[str]) -> int:
        env = {**os.environ, "OPENSSL_CONF": os.devnull}
        key, cert = tmp_path / "key.pem", tmp_path / "cert.pem"
        subprocess.run(
            [openssl, "req", "-x509", *KEYS[certificate], "-nodes", "-days", "1"]
            + ["-subj", "/CN=localhost", "-keyout", key, "-out", cert],
            env=env,
            capture_output=True,
            check=True,
        )
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            port = free.getsockname()[1]
        server = subprocess.Popen(
            [openssl, "s_server", "-accept", f"127.0.0.1:{port}", "-key", key, "-cert", cert]
            + ["-quiet", *options],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        servers.append(server)
        for _ in range(100):
            assert server.poll() is None, "server stopped"
            with socket.socket() as client:
                if client.connect_ex(("127.0.0.1", port)) == 0:
                    return port
            time.sleep(0.05)
        raise AssertionError("server did not start")

    yield start
    for server in servers:
        server.kill()
        server.wait()


@pytest.mark.tls
@pytest.mark.parametrize("endpoint", ENDPOINTS, ids=lambda e: e["id"])
def test_probe_reports_exactly_what_the_endpoint_accepts(serve, openssl, endpoint):
    port = serve(endpoint["certificate"], endpoint["options"])
    found = tls_probe.probe("127.0.0.1", port, openssl)
    exchanges = {
        (f.detail.removeprefix("Accepted offer: "), f.algorithm, is_quantum_vulnerable(f.algorithm))
        for f in found
        if f.use == "key-establishment"
    }
    assert exchanges == {
        (a["offer"], a["algorithm"], a["quantum_vulnerable"]) for a in endpoint["accepts"]
    }
    assert [f.algorithm for f in found if f.detail == "Certificate"] == [endpoint["certificate"]]


@pytest.mark.tls
@pytest.mark.parametrize(
    ("options", "algorithm"),
    [
        (["-tls1_3", "-groups", "P-384"], "EC-P-384"),
        (["-tls1_2", "-cipher", "DHE-RSA-AES256-GCM-SHA384"], "FFDH-2048"),
    ],
)
def test_other_key_exchanges_are_named(serve, openssl, options, algorithm):
    found = tls_probe.probe("127.0.0.1", serve("RSA-2048", options), openssl)
    assert {f.algorithm for f in found if f.use == "key-establishment"} == {algorithm}


@pytest.mark.tls
def test_an_endpoint_that_does_not_answer_is_an_error(openssl):
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        with pytest.raises(tls_probe.ProbeError, match="did not answer"):
            tls_probe.probe("127.0.0.1", free.getsockname()[1], openssl)


def test_other_machines_are_refused_without_a_connection(monkeypatch, capsys):
    """Threat K3. The address is reserved for documentation."""
    monkeypatch.setattr(tls_probe, "run", lambda *a: pytest.fail("a command was run"))
    assert cli.main(["probe", "192.0.2.1", "443"]) == 2
    assert "not this machine" in capsys.readouterr().err


def test_name_that_resolves_elsewhere_is_refused(monkeypatch):
    answer = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 443))]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: answer)
    with pytest.raises(tls_probe.ProbeError, match="not this machine"):
        tls_probe.address("localhost", 443, allow_remote=False)
    assert tls_probe.address("localhost", 443, allow_remote=True) == "192.0.2.1:443"


def test_openssl_without_hybrid_groups_is_refused(monkeypatch):
    """Otherwise an old client would make every server look classical."""
    monkeypatch.setattr(tls_probe, "run", lambda *a: "secp256r1:x25519")
    with pytest.raises(tls_probe.ProbeError, match="3.5 or later"):
        tls_probe.probe("127.0.0.1", 443, Path(shutil.which("openssl") or "openssl"))


def test_lost_connection_is_not_a_refusal(monkeypatch):
    """The first offer is accepted, then the server goes away."""
    accepted = "CONNECTED(00000003)\nNegotiated TLS1.3 group: X25519MLKEM768\n"
    accepted += "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n"
    answers = iter(["X25519MLKEM768", accepted, "connect:errno=111\n"])
    monkeypatch.setattr(tls_probe, "run", lambda *a: next(answers))
    with pytest.raises(tls_probe.ProbeError, match="did not answer the offer: classical"):
        tls_probe.probe("127.0.0.1", 443, Path("openssl"))


def test_a_silent_server_is_an_error(monkeypatch):
    def slow(*a, **k):
        raise subprocess.TimeoutExpired("openssl", 15)

    monkeypatch.setattr(subprocess, "run", slow)
    with pytest.raises(tls_probe.ProbeError, match="no answer"):
        tls_probe.run(Path("openssl"), "version")


@pytest.mark.parametrize("output", ["", "New, (NONE), Cipher is (NONE)\n"])
def test_refused_offer_is_not_a_finding(output):
    assert tls_probe.chosen(output) is None
