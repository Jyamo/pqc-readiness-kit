"""Scanned files are untrusted. See threats K2 and K4 in docs/threat-model.md."""

import json
import os
import time

import prepare_estate
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from pqc_readiness import __main__ as cli
from pqc_readiness import cbom, scan


def test_scanned_code_is_never_run(tmp_path):
    marker = tmp_path / "marker"
    code = f"import pathlib, hashlib\npathlib.Path({str(marker)!r}).touch()\nhashlib.md5()\n"
    estate = tmp_path / "estate"
    estate.mkdir()
    for name in ("setup.py", "conftest.py", "__init__.py"):
        (estate / name).write_text(code, encoding="utf-8")
    assert len(scan.scan(estate).findings) == 3
    assert not marker.exists()


def test_links_and_special_files_are_not_opened(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "a.py").write_text("import hashlib\nhashlib.md5()", encoding="utf-8")
    estate = tmp_path / "estate"
    estate.mkdir()
    (estate / "file.py").symlink_to(outside / "a.py")
    (estate / "folder").symlink_to(outside)
    (estate / "loop").symlink_to(estate)
    os.mkfifo(estate / "pipe.py")
    result = scan.scan(estate)
    assert result.findings == []
    link = "symbolic link, not followed"
    assert dict(result.skipped) == {
        "file.py": link,
        "folder": link,
        "loop": link,
        "pipe.py": "not a regular file",
    }


def test_files_that_no_detector_reads_are_listed(tmp_path, capsys):
    estate = prepare_estate.prepare(tmp_path / "estate")
    unread = {"batch/tokens.pyc", "archive/2019-records.bin", "release/signing.yaml"}
    assert unread <= set(scan.scan(estate).no_detector)
    cli.main(["scan", str(estate)])
    listed = capsys.readouterr().out.partition("No detector reads these files:")[2]
    assert all(name in listed for name in unread)


def test_large_file_is_skipped_and_listed(tmp_path):
    with (tmp_path / "big.py").open("wb") as handle:
        handle.truncate(scan.MAX_BYTES + 1)
    (tmp_path / "small.py").write_text("import hashlib\nhashlib.md5()", encoding="utf-8")
    result = scan.scan(tmp_path)
    assert [name for name, _ in result.skipped] == ["big.py"]
    assert [f.file for f in result.findings] == ["small.py"]


HOSTILE = {
    "markers.pem": b"-----BEGIN CERTIFICATE-----\n" * 150_000,
    "empty.crt": b"-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n",
    "junk.der": b"0" * 1_000_000,
    "nested.py": b"(" * 100_000,
    "chain.py": b"import a\na" + b".b" * 50_000 + b"()",
    "null.py": b"import hashlib\0",
    "comments.js": b"/*" * 1_000_000,
    "quotes.go": b"\"'`" * 500_000,
    "braces.go": b"rsa.GenerateKey(" * 100_000,
    "nginx.conf": b"server {" * 200_000,
    "quote/nginx.conf": b'"' + b"\\" * 1_000_001,
    "package.json": b"[" * 100_000,
    "list/package.json": b'{"dependencies": [1, {}]}',
    "sshd_config": b"KexAlgorithms \xff\xfe,,,\n" * 1000,
    "go.mod": b"a/" * 1_000_000,
    "requirements.txt": b"a" * 2_000_000,
}


@pytest.mark.parametrize("name", sorted(HOSTILE))
def test_hostile_file_does_not_stop_or_stall_the_scan(tmp_path, name):
    target = tmp_path / name
    target.parent.mkdir(exist_ok=True)
    target.write_bytes(HOSTILE[name])
    (tmp_path / "zz.py").write_text("import hashlib\nhashlib.md5()", encoding="utf-8")
    start = time.monotonic()
    result = scan.scan(tmp_path)
    assert time.monotonic() - start < 10
    assert "zz.py" in {f.file for f in result.findings}
    cbom.to_json(result)


def test_huge_crafted_key_does_not_stall_the_scan(tmp_path):
    """Checking whether these numbers are prime would take minutes."""
    p, q = 2**44497 - 1, 2**23209 - 1
    numbers = rsa.RSAPrivateNumbers(p, q, 3, 1, 1, 1, rsa.RSAPublicNumbers(65537, p * q))
    key = numbers.private_key(unsafe_skip_rsa_key_validation=True)
    encodings = serialization.Encoding
    for encoding, name in ((encodings.PEM, "a.key"), (encodings.DER, "a.der")):
        data = key.private_bytes(
            encoding,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        (tmp_path / name).write_bytes(data)
    start = time.monotonic()
    result = scan.scan(tmp_path)
    assert time.monotonic() - start < 10
    assert [f.algorithm for f in result.findings] == ["RSA-67706", "RSA-67706"]


def test_servers_that_inherit_one_line_report_it_once(tmp_path):
    server = "server { listen 443 ssl; }"
    text = f"http {{ ssl_protocols TLSv1.3; ssl_ecdh_curve X25519; {server} {server} }}"
    (tmp_path / "nginx.conf").write_text(text, encoding="utf-8")
    assert [f.algorithm for f in scan.scan(tmp_path).findings] == ["X25519"]


def test_a_failing_detector_is_listed(tmp_path, monkeypatch):
    def fail(file, data):
        raise RuntimeError

    monkeypatch.setattr(scan.patterns, "detect", fail)
    (tmp_path / "a.txt").write_text("x", encoding="utf-8")
    assert "RuntimeError" in scan.scan(tmp_path).skipped[0][1]


def test_file_names_cannot_control_the_terminal(tmp_path, capsys):
    name = "a\x1b[2J\n.py"
    (tmp_path / name).write_text("import hashlib\nhashlib.md5()", encoding="utf-8")
    (tmp_path / os.fsdecode(b"\xff.bin")).write_bytes(b"x")
    assert cli.main(["scan", str(tmp_path), "--cbom", str(tmp_path / "out.json")]) == 0
    output = capsys.readouterr().out
    assert "\x1b" not in output
    assert "a\\x1b[2J\\n.py" in output


def test_key_material_never_reaches_the_output(tmp_path, capsys):
    estate = prepare_estate.prepare(tmp_path / "estate")
    assert cli.main(["scan", str(estate), "--cbom", str(tmp_path / "out.json")]) == 0
    output = capsys.readouterr().out + (tmp_path / "out.json").read_text(encoding="utf-8")
    for name in ("batch/legacy-batch.key", "batch/partner-upload.key", "web/certs/storefront.crt"):
        lines = (estate / name).read_text(encoding="utf-8").splitlines()[1:-1]
        assert lines
        assert not any(line[:20] in output for line in lines)
    assert "This list is not complete" in output


def test_cbom_is_valid_and_carries_every_finding(tmp_path):
    result = scan.scan(prepare_estate.prepare(tmp_path / "estate"))
    document = json.loads(cbom.to_json(result))
    assert (document["bomFormat"], document["specVersion"]) == ("CycloneDX", "1.7")
    places = [
        (c["name"], o["location"], o.get("line"))
        for c in document["components"]
        for o in c["evidence"]["occurrences"]
    ]
    expected = [(f.algorithm or "unidentified", f.file, f.line) for f in result.findings]
    assert sorted(places, key=str) == sorted(expected, key=str)
    properties = {p["name"]: p["value"] for p in document["properties"]}
    assert properties["pqc-readiness-kit:complete"] == "false"


def test_invalid_cbom_is_refused(tmp_path, monkeypatch):
    real = cbom.JsonV1Dot7.output_as_string
    monkeypatch.setattr(
        cbom.JsonV1Dot7,
        "output_as_string",
        lambda self, **k: real(self, **k).replace('"cryptographic-asset"', '"nonsense"'),
    )
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.md5()", encoding="utf-8")
    with pytest.raises(ValueError, match="does not match"):
        cbom.to_json(scan.scan(tmp_path))


def test_missing_folder_is_an_error(tmp_path, capsys):
    assert cli.main(["scan", str(tmp_path / "gone")]) == 2
    assert "error" in capsys.readouterr().err
