"""Prove what each TLS policy accepts and refuses, from recorded connections."""

import re
from pathlib import Path

import pytest
import tls_demo
import wire

from pqc_readiness import scan, tls_probe
from pqc_readiness.algorithms import is_quantum_vulnerable
from pqc_readiness.config import TLS12_ALLOWED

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

REFUSED = {CLASSICAL: 40, OLD: 70, STATIC_RSA: 70}  # client: alert


@pytest.mark.parametrize(("client", "alert"), REFUSED.items())
def test_required_policy_refuses_classical_clients(results, client, alert):
    connection = results[AFTER, client]
    offered = [group for offer in wire.offers(connection.client_bytes) for group in offer.groups]
    assert wire.X25519MLKEM768 not in offered
    assert wire.answer(connection.server_bytes).alert == alert
    assert not connection.echoed
    assert not wire.application_data(connection.client_bytes)
    assert not wire.application_data(connection.server_bytes)


@pytest.mark.parametrize("client", REFUSED)
def test_the_same_clients_work_before_the_policy_changes(results, client):
    """So the refusal comes from the policy and not from a broken client."""
    for policy in (BEFORE, DURING):
        assert results[policy, client].echoed
        assert exchange(results[policy, client]) in {"X25519", "Static RSA"}


def test_a_strict_client_refuses_a_classical_server(results):
    connection = results[BEFORE, STRICT]
    assert exchange(connection) == "Refused (handshake failure)"
    assert not connection.echoed


# Report-only: the step before enforcing


def during(results, policy=DURING) -> dict:
    return {client.name: results[policy, client.name] for client in tls_demo.CLIENTS}


def test_report_lists_exactly_the_clients_that_policy_3_refuses(results):
    listed = {name for name, c in during(results).items() if tls_demo.would_be_refused(c)}
    really_refused = {
        client.name
        for client in tls_demo.CLIENTS
        if wire.answer(results[AFTER, client.name].server_bytes).alert is not None
    }
    assert listed == really_refused == set(REFUSED)


def test_report_only_blocks_nothing(results):
    assert all(connection.echoed for connection in during(results).values())


def test_report_text_names_each_client_and_what_it_used(results):
    lines = tls_demo.report(during(results)).splitlines()
    assert [line.split(": used")[0] for line in lines if line.startswith("- ")] == [
        f"- {name}" for name in REFUSED
    ]
    assert all("Would be refused under policy 3" in line for line in lines[: len(REFUSED)])
    assert lines[-1] == "3 of 6 connections would be refused under policy 3."


def test_report_only_command(openssl, monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["tls_demo", "--openssl", str(openssl), "--report-only"])
    assert tls_demo.main() == 0
    output = capsys.readouterr().out.strip()
    assert output in (tls_demo.HERE / "README.md").read_text(encoding="utf-8")
    assert "3 of 6 connections" in output


def test_report_under_the_flat_list_would_blame_the_wrong_client(results):
    """Why the report runs under policy 2: the client below supports hybrid."""
    assert tls_demo.would_be_refused(results["flat-list", CAUTIOUS])
    assert not tls_demo.would_be_refused(results[DURING, CAUTIOUS])
    assert results[AFTER, CAUTIOUS].echoed


def test_connection_that_was_already_refused_is_not_listed(results):
    assert not tls_demo.would_be_refused(results[AFTER, CLASSICAL])


# The playbook: the path before, and the way back


def test_hybrid_makes_the_first_message_larger_than_one_packet(results):
    """The same client sends a classical offer first and a hybrid one after a retry."""
    classical, hybrid = (o.size for o in wire.offers(results[DURING, CAUTIOUS].client_bytes))
    assert classical < 1460 < hybrid
    page = (tls_demo.HERE.parent / "docs/playbook.md").read_text(encoding="utf-8")
    assert f"grows from {classical:,} to {hybrid:,} bytes" in " ".join(page.split())


@pytest.fixture(scope="module")
def rolled_back(openssl):
    """One service, one certificate: enforce policy 3, then return to policy 2."""
    return tls_demo.run_all(openssl, [tls_demo.REQUIRED, tls_demo.PREFERRED])


def test_rolling_back_restores_the_clients_that_were_cut_off(rolled_back):
    for client in REFUSED:
        assert not rolled_back[AFTER, client].echoed
        assert rolled_back[DURING, client].echoed


@pytest.mark.parametrize("client", [MODERN, CAUTIOUS, STRICT])
def test_rolling_back_to_policy_2_keeps_hybrid_and_policy_1_does_not(rolled_back, results, client):
    assert exchange(rolled_back[DURING, client]) == HYBRID
    assert exchange(results[BEFORE, client]) != HYBRID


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


def test_scan_and_probe_both_catch_the_groups_only_mistake(probed):
    findings = scan.scan(tls_demo.HERE).findings
    in_file = {(f.algorithm, f.status, f.detail) for f in findings if "groups-only" in f.file}
    assert in_file == {(HYBRID, "found", ""), (None, "partial", TLS12_ALLOWED)}
    assert "RSA" in vulnerable(probed["groups-only"])
    warned = {f.file for f in findings if f.detail == TLS12_ALLOWED}
    assert warned == {"mistakes/groups-only.cnf"}


# The page and the policies


def test_page_shows_the_real_result(results):
    page = (tls_demo.HERE / "README.md").read_text(encoding="utf-8")
    assert tls_demo.table(results) in page
    assert tls_demo.report(during(results)) in page


def test_required_policy_needs_both_lines():
    text = Path(tls_demo.REQUIRED).read_text(encoding="utf-8")
    settings = dict(re.findall(r"^(MinProtocol|Groups) = (.+)$", text, re.MULTILINE))
    assert settings == {"MinProtocol": "TLSv1.3", "Groups": HYBRID}
