"""Prove what each TLS policy accepts and refuses, from recorded connections."""

import re
from pathlib import Path

import pytest
import tls_demo
import wire

from pqc_readiness import scan, tls_probe
from pqc_readiness.algorithms import is_quantum_vulnerable

pytestmark = pytest.mark.tls

HYBRID = "X25519MLKEM768"
MODERN, CAUTIOUS, CLASSICAL, OLD, STATIC_RSA, STRICT = (c.name for c in tls_demo.CLIENTS)
BEFORE, DURING, AFTER = "1-classical", "2-hybrid-preferred", "3-hybrid-required"


@pytest.fixture(scope="module")
def results(openssl):
    return tls_demo.run_all(openssl)


def exchange(connection) -> str:
    """The key exchange alone, without the notes."""
    return connection.result.split(",")[0]


# Hybrid is really negotiated


@pytest.mark.parametrize("policy", [DURING, AFTER])
@pytest.mark.parametrize("client", [MODERN, CAUTIOUS, STRICT])
def test_hybrid_is_negotiated_on_the_wire(results, policy, client):
    connection = results[policy, client]
    seen = wire.answer(connection.server_bytes)
    assert (seen.version, seen.group) == (0x0304, wire.X25519MLKEM768)
    # RFC 10024, sections 4.1 and 4.2: ML-KEM-768 part plus 32 bytes for X25519.
    assert wire.offers(connection.client_bytes)[-1].shares[wire.X25519MLKEM768] == 1184 + 32
    assert seen.share_size == 1088 + 32
    assert connection.echoed
    assert f"Negotiated TLS1.3 group: {HYBRID}" in connection.reported


def test_message_is_not_readable_in_the_recording(results):
    for connection in results.values():
        recorded = connection.client_bytes + connection.server_bytes
        for text in (tls_demo.MESSAGE, tls_demo.MESSAGE[::-1]):
            assert text.encode() not in recorded


# Classical is refused, but only when the policy requires hybrid


@pytest.mark.parametrize(("client", "alert"), [(CLASSICAL, 40), (OLD, 70), (STATIC_RSA, 70)])
def test_required_policy_refuses_classical_clients(results, client, alert):
    connection = results[AFTER, client]
    offered = [group for offer in wire.offers(connection.client_bytes) for group in offer.groups]
    assert wire.X25519MLKEM768 not in offered
    assert wire.answer(connection.server_bytes).alert == alert
    assert not connection.echoed
    assert not wire.application_data(connection.client_bytes)
    assert not wire.application_data(connection.server_bytes)


@pytest.mark.parametrize("client", [CLASSICAL, OLD, STATIC_RSA])
def test_the_same_clients_work_before_the_policy_changes(results, client):
    """So the refusal comes from the policy and not from a broken client."""
    for policy in (BEFORE, DURING):
        assert results[policy, client].echoed
        assert exchange(results[policy, client]) in {"X25519", "Static RSA"}


def test_a_strict_client_refuses_a_classical_server(results):
    connection = results[BEFORE, STRICT]
    assert exchange(connection) == "Refused (handshake failure)"
    assert not connection.echoed


# The two mistakes


def test_restricting_groups_alone_leaves_tls12_open(results):
    assert exchange(results["groups-only", CLASSICAL]).startswith("Refused")
    for client, expected in ((OLD, "Finite-field DH"), (STATIC_RSA, "Static RSA")):
        assert exchange(results["groups-only", client]) == expected
        assert results["groups-only", client].echoed


def test_flat_list_silently_downgrades_a_client_that_supports_hybrid(results):
    connection = results["flat-list", CAUTIOUS]
    assert wire.X25519MLKEM768 in wire.offers(connection.client_bytes)[0].groups
    assert exchange(connection) == "X25519"
    fixed = results[DURING, CAUTIOUS]
    assert exchange(fixed) == HYBRID
    assert len(wire.offers(fixed.client_bytes)) == 2


# Before and after, with the kit's own scanner and probe


def vulnerable(findings) -> set[str]:
    return {
        f.algorithm
        for f in findings
        if f.use == "key-establishment" and f.algorithm and is_quantum_vulnerable(f.algorithm)
    }


@pytest.fixture(scope="module")
def probed(openssl, tmp_path_factory):
    folder = tmp_path_factory.mktemp("probe")
    tls_demo.make_certificate(openssl, folder)
    found = {}
    for policy in tls_demo.POLICIES:
        with tls_demo.server(openssl, folder, policy) as port:
            found[policy.stem] = tls_probe.probe("127.0.0.1", port, openssl)
    return found


def test_probe_shows_the_migration_worked(probed):
    assert vulnerable(probed[BEFORE]) == {"X25519", "RSA"}
    assert vulnerable(probed[AFTER]) == set()
    exchanges = {f.algorithm for f in probed[AFTER] if f.use == "key-establishment"}
    assert exchanges == {HYBRID}


def test_authentication_is_still_classical(probed):
    """The demo moves key exchange only. The certificate stays quantum-vulnerable."""
    assert [f.algorithm for f in probed[AFTER] if f.use == "signature"] == ["RSA-3072"]


def test_a_file_scan_alone_misses_the_groups_only_mistake(probed):
    """Why the kit has a probe as well. docs/scanner.md lists this limit."""
    found = scan.scan(tls_demo.HERE)
    in_file = [f for f in found.findings if f.file == "mistakes/groups-only.cnf"]
    assert {f.algorithm for f in in_file} == {HYBRID}
    assert "RSA" in vulnerable(probed["groups-only"])


# The page and the policies


def test_page_shows_the_real_result(results):
    page = (tls_demo.HERE / "README.md").read_text(encoding="utf-8")
    assert tls_demo.table(results) in page


def test_required_policy_needs_both_lines():
    text = Path(tls_demo.REQUIRED).read_text(encoding="utf-8")
    settings = dict(re.findall(r"^(MinProtocol|Groups) = (.+)$", text, re.MULTILINE))
    assert settings == {"MinProtocol": "TLSv1.3", "Groups": HYBRID}
