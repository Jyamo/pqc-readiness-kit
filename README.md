# pqc-readiness-kit

[![CI](https://github.com/Jyamo/pqc-readiness-kit/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Jyamo/pqc-readiness-kit/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Jyamo/pqc-readiness-kit/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/Jyamo/pqc-readiness-kit/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Jyamo/pqc-readiness-kit/badge)](https://scorecard.dev/viewer/?uri=github.com/Jyamo/pqc-readiness-kit)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue.svg)](LICENSE)

A reference kit showing how an organisation finds its quantum-vulnerable
cryptography, prioritises what to migrate, and proves that a migration worked.
It is about architecture and evidence, not cryptography research.

**Status:** foundation, threat model, first decisions, sample estate, scanner,
risk prioritisation, hybrid TLS demo, migration playbook and standards crosswalk.
The closing guides are not written yet.

Start with the [threat model](docs/threat-model.md), the
[architecture decisions](docs/adr/README.md), the
[sample estate](estate/README.md), the [scanner](docs/scanner.md),
[how the ranking works](docs/prioritisation.md), the
[hybrid TLS demo](demo/README.md), the [migration playbook](docs/playbook.md) and
the [standards crosswalk](docs/crosswalk.md).

## What is planned

| Part | State |
|---|---|
| Repository foundation and hardened CI | Built |
| Threat model and architecture decisions | Built |
| Sample estate with planted cryptography | Built |
| Scanner producing a CycloneDX CBOM and a coverage report | Built |
| Risk prioritisation | Built |
| Hybrid post-quantum TLS demo | Built |
| Migration playbook and standards crosswalk | Built |
| Brief for decision makers and guided demo | Planned |

**About the scanner:** it is small on purpose. It exists to show the approach
and to be honest about [what it finds and misses](docs/coverage.md). For a production estate, use an
established tool such as [CBOMkit](https://github.com/cbomkit/cbomkit) or similar.

## Ground rules

- No home-made cryptography. Only well-established libraries are used.
- No real secrets, paid services or production endpoints.
- The sample estate is generic and fictional.
- Every claim is tested or labelled as not tested.

## What is tested

| Claim | Label | Evidence |
|---|---|---|
| Actions are pinned, tokens are read-only by default and pip installs are hash-checked | Tested on every pull request | [tools/repo_policy.py](tools/repo_policy.py), [tests/test_repo_policy.py](tests/test_repo_policy.py) |
| The gate is green only when every CI job succeeded | Tested on every pull request | [tools/gate.py](tools/gate.py), [tests/test_gate.py](tests/test_gate.py) |
| Gitleaks reports a planted fake token | Tested on every pull request, for one token type | [tools/gitleaks_selftest.sh](tools/gitleaks_selftest.sh) |
| The history contains no secrets | Scanned, not proven. Gitleaks finds known patterns only | [CI workflow](.github/workflows/ci.yml) |
| Cited standards match their publisher's page and are not marked withdrawn | Tested on every pull request, for sources read directly. Pages that do not answer are reported as "could not check" | [docs/sources.md](docs/sources.md), [tools/check_links.py](tools/check_links.py) |
| Links work, inside and outside the repository | Tested on every pull request, with the same limit. Links to this repository on GitHub cannot be checked while it is private | [tests/test_check_links.py](tests/test_check_links.py) |
| The sample estate contains what its ground truth says | Tested on every pull request, without the scanner. Configuration files are checked by text only and never loaded | [estate/ground-truth.yaml](estate/ground-truth.yaml), [tests/test_estate.py](tests/test_estate.py) |
| The scanner reports exactly what the ground truth expects, including what it misses | Tested on every pull request, on our own small sample. This is not a detection rate | [docs/coverage.md](docs/coverage.md), [tests/test_coverage.py](tests/test_coverage.py) |
| Scanned files are never run, and hostile files do not stop a scan | Tested on every pull request, for a set of hostile files | [tests/test_scan_safety.py](tests/test_scan_safety.py) |
| The TLS probe tells hybrid, classical and static RSA key exchange apart | Tested on every pull request, against local OpenSSL test servers only | [tests/test_tls_probe.py](tests/test_tls_probe.py) |
| The CBOM follows the CycloneDX 1.7 schema | Tested on every pull request. Import into other tools is not tested | [tests/test_scan_safety.py](tests/test_scan_safety.py) |
| The ranking follows its published rules | Tested on every pull request. Whether the rules suit your organisation is not something a test can show | [docs/prioritisation.md](docs/prioritisation.md), [tests/test_priorities.py](tests/test_priorities.py) |
| The dates used are NIST's current ones | Compared with NIST's published data on every pull request. If NIST does not answer, this is reported as "could not check" | [tools/nist_schedule.py](tools/nist_schedule.py), [tests/test_schedule.py](tests/test_schedule.py) |
| Hybrid key exchange is really negotiated | Tested on every pull request from recorded bytes, with OpenSSL's test server and client only | [demo/README.md](demo/README.md), [tests/test_tls_demo.py](tests/test_tls_demo.py) |
| Classical-only clients are refused when the policy requires hybrid | Tested on every pull request, for TLS 1.3 and TLS 1.2 clients. The same clients connect under the earlier policies, and a report-only step lists exactly those clients beforehand | [tests/test_tls_demo.py](tests/test_tls_demo.py) |
| Rolling back from the strict policy restores the clients it cut off, and keeps hybrid for the rest | Tested on every pull request, for the demo server. The approvals and end dates in the playbook are a process and are not tested | [docs/playbook.md](docs/playbook.md), [tests/test_tls_demo.py](tests/test_tls_demo.py) |
| Cited sections exist and carry the title given | Checked against the documents on every pull request. Whether our reading of them is right is not something a test can show | [docs/crosswalk.md](docs/crosswalk.md), [tools/crosswalk.py](tools/crosswalk.py) |
| The kit meets a standard or control | **Not claimed.** The crosswalk shows how parts relate, not compliance | [docs/crosswalk.md](docs/crosswalk.md) |
| Authentication is post-quantum | **No.** The demo's certificate is classical, and a test confirms it | [demo/README.md](demo/README.md) |
| The repository contains no home-made cryptography | Guarded, not proven. The check covers Python and a short list of signs | [tools/no_homemade_crypto.py](tools/no_homemade_crypto.py) |
| Dependabot waits 7 days before proposing a version | Setting is checked; Dependabot's behaviour is not tested. Security updates do not wait | [.github/dependabot.yml](.github/dependabot.yml) |
| Branch ruleset, CodeQL, Scorecard and private reporting | **Not active until public**, and not tested. The CodeQL and Scorecard badges show no result until then | [docs/going-public.md](docs/going-public.md) |

## Run the checks

You need Linux on x86-64, Python 3.13, ShellCheck and OpenSSL. Go, Java and Node
run three of the planted samples; without them those tests are skipped here, but
CI fails if one is missing. Building OpenSSL 3.5 needs a C compiler, Perl and
Make, and takes a few minutes at most. The commands match
[the CI workflow](.github/workflows/ci.yml), apart from Zizmor, which runs
offline here and also makes online checks in CI.

```bash
python3.13 -m venv .venv && . .venv/bin/activate
pip install --require-hashes --only-binary :all: --no-deps -r requirements/dev.txt
ruff check . && ruff format --check .
python tools/repo_policy.py && python tools/no_homemade_crypto.py && pytest
python tools/check_links.py && python tools/crosswalk.py
python tools/nist_schedule.py --check
shellcheck tools/*.sh
zizmor --offline --strict-collection .github
tools/build_openssl.sh "$PWD/.venv/openssl"
OPENSSL35=.venv/openssl/bin/openssl pytest -m tls
tools/fetch_tool.sh actionlint .venv/bin && actionlint
tools/fetch_tool.sh gitleaks .venv/bin
tools/gitleaks_selftest.sh .venv/bin/gitleaks && gitleaks git --redact .
```

## Layout

| Path | Contents |
|---|---|
| [.github/](.github) | Workflows, Dependabot settings and the branch ruleset |
| [demo/](demo) | Hybrid TLS demo and its policy files |
| [examples/](examples) | An example description of the systems to rank |
| [estate/](estate) | Sample estate with planted cryptography and its ground truth |
| [docs/](docs) | Threat model, decision records, playbook, crosswalk, scanner and ranking guides, coverage, sources and the going-public checklist |
| [requirements/](requirements) | Pinned and hashed Python packages |
| [src/](src) | The scanner and the ranking |
| [tests/](tests) | Tests |
| [tools/](tools) | Scripts that check the repository, build OpenSSL and generate pages |

## How this was built

- **Designed and decided by me.** I set the threat model, the controls and the
  rules for proof.
- **Drafted by AI.** Claude Code wrote most of the code, tests and docs to that
  design, and is named as co-author.
- **Reviewed by a second AI.** A separate Claude session reviewed each step
  before merge. It is the same family of model, so this is a second look, not an
  independent audit.

Nothing here should be believed because of who wrote it. The repository contains
no independent human audit.

## Honest labels

Built from scratch on personal time with open-source tools. Not affiliated with,
or derived from, any employer's systems or code.

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability.

## Licence

[Apache-2.0](LICENSE). Copyright 2026 James Musiitwa. See [NOTICE](NOTICE).
