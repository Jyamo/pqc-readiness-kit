# Scanner

A small scanner that lists the cryptography in a folder, marks what a quantum
computer could break, and says what it could not read. It exists to show the
approach. **For a production estate, use an established tool** such as
[CBOMkit](https://github.com/cbomkit/cbomkit) or similar
([ADR 0004](adr/0004-small-scanner.md)).

**The result is never complete.** [What the scanner finds and misses](coverage.md)
is generated from a test, and includes the misses.

## Run

Set up Python as in the main [README](../README.md#run-the-checks), then make a
full copy of the sample estate and scan it:

```bash
python tools/prepare_estate.py /tmp/estate
PYTHONPATH=src python -m pqc_readiness scan /tmp/estate --cbom /tmp/cbom.json
```

To ask a TLS server on this machine what it accepts, using OpenSSL 3.5 or later:

```bash
PYTHONPATH=src python -m pqc_readiness probe localhost 8443
```

## Read the result

| Word | Meaning |
|---|---|
| `VULNERABLE` | A large quantum computer could break this algorithm |
| `-` | Not quantum-vulnerable. It can still be weak for other reasons, such as MD5 |
| `UNKNOWN` | Something is here, but the scanner cannot tell which algorithm |
| `high` | Read from a key, a setting or a parsed Python call |
| `low` | Matched by a text pattern, or not identified |

Work through the `UNKNOWN` lines and the two lists at the end, "No detector reads
these files" and "Skipped". They are where cryptography can hide.

The CBOM is a [CycloneDX 1.7](https://cyclonedx.org/docs/1.7/json/) file. It is
checked against the CycloneDX schema before it is written. It carries a property
that marks it as incomplete.

**Treat both outputs as confidential.** They contain no key material, but they
show an attacker where the weak points are.

## What it reads

| Input | How |
|---|---|
| Certificates, requests, keys, SSH public keys | Parsed with the `cryptography` library. Nothing is decrypted |
| nginx, sshd and OpenSSL settings | Explicit settings only. Defaults are reported as unknown, and included files are not followed |
| Python | Syntax tree. Code is never run |
| Go, Java, JavaScript | Text patterns, low confidence |
| `requirements*.txt`, `package.json`, `go.mod` | A short list of known libraries |
| TLS endpoint | Four offers made with the OpenSSL command line |

## Next step

[Rank what to migrate first](prioritisation.md).

## Limits

- An OpenSSL file that names only hybrid or post-quantum groups, without
  `MinProtocol = TLSv1.3` in the same section, is reported as "TLS 1.2 still
  allowed". Other ways to turn TLS 1.2 off, such as the `Protocol` setting, are not
  recognised, so the warning can be wrong.
- The algorithm lists are short. A name that is not in them is reported as
  unknown in settings, and is **not seen at all** in source code or manifests.
- The use of an RSA or elliptic-curve key is inferred from other calls in the
  same Python file. It can be wrong.
- Files over 5 MB and symbolic links are skipped, and listed.
- The probe reports what the server chose for each offer, not everything it
  accepts. TLS 1.1 and older are not tried.
- The probe refuses any address that is not this machine unless `--allow-remote`
  is given. Use that only with permission from the system's owner.

## Libraries

| Library | Version | Why it can be relied on here |
|---|---|---|
| OpenSSL | 3.5.10 | The 3.5 series added ML-KEM, ML-DSA and hybrid TLS groups ([release notes](https://github.com/openssl/openssl/blob/openssl-3.5.10/NEWS.md)) |
| cryptography | 51.0.1 | Reads ML-KEM and ML-DSA keys ([release notes](https://github.com/pyca/cryptography/blob/51.0.1/CHANGELOG.rst)) |
| cyclonedx-python-lib | 11.14.0 | Writes and validates CycloneDX 1.7 ([release notes](https://github.com/CycloneDX/cyclonedx-python-lib/blob/v11.14.0/CHANGELOG.md)) |
