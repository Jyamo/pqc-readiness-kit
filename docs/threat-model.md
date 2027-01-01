# Threat model

This page covers two things: the quantum risk to an organisation's cryptography,
and the ways this kit itself could mislead or cause harm.

**States used below**

- **Tested:** a check in CI covers it. The evidence says what the check does.
- **Planned:** the kit will address it. Nothing covers it yet.
- **Not covered:** the kit will not address it.

## Quantum risk to an organisation

### What is at risk

- **Long-lived confidential data in transit.** Its protection depends on key
  establishment that a large quantum computer could break.
- **Stored data whose keys are wrapped with RSA or elliptic-curve keys.**
- **Trust.** Certificates, code signatures and signed documents rely on
  signature algorithms with the same weakness.
- **The ability to change.** If algorithms are fixed in code or hardware,
  migration can take longer than the data can wait.

### Who the adversary is

- **The collector** records encrypted traffic or copies stored ciphertext today
  and waits. They need no quantum computer yet, and the victim sees nothing.
- **The forger** has a quantum computer and forges signatures. This works only
  once such a machine exists.
- **The misconfigured peer** is not hostile. It speaks only classical
  cryptography, and a lenient server accepts it without anyone noticing.

### Threats

| ID | Threat | Response | State | Evidence |
|---|---|---|---|---|
| Q1 | Recorded traffic is decrypted later | Hybrid post-quantum key establishment first ([ADR 0001](adr/0001-prioritise-harvest-now-decrypt-later.md)). Shown in a [demo](../demo/README.md) with OpenSSL only. It does not help traffic recorded earlier | Tested | [test_tls_demo.py](../tests/test_tls_demo.py) |
| Q2 | Stored ciphertext is decrypted later | [Rank by how long the data must stay secret](prioritisation.md). This orders the work and does not remove the risk. Re-encrypting does not protect copies already taken | Tested | [test_priorities.py](../tests/test_priorities.py) |
| Q3 | Certificates or signatures are forged | Inventory and rank them. The demo does not migrate certificates | Not covered | None |
| Q4 | A connection silently falls back to classical key exchange | Policy that refuses classical peers, with tests that prove the refusal ([ADR 0006](adr/0006-enforce-hybrid-by-policy.md)) | Tested | [test_tls_demo.py](../tests/test_tls_demo.py) |
| Q5 | A migration breaks systems and is rolled back for good | Crypto agility and a [playbook](playbook.md) with rollback steps ([ADR 0002](adr/0002-crypto-agility.md)). The tests cover rolling back a TLS policy. Approvals and end dates are a process and are not tested | Tested | [test_tls_demo.py](../tests/test_tls_demo.py) |
| Q6 | A flaw is found in a new algorithm or its implementation | Hybrid key exchange, which is designed to hold while either part does, and algorithms that can be replaced by configuration. The tests show the replacement, not the hold | Tested | [test_tls_demo.py](../tests/test_tls_demo.py) |
| Q7 | A classical public-key algorithm weakens before a quantum computer exists | Rank by NIST's current status and dates, and notice when they change | Tested | [test_schedule.py](../tests/test_schedule.py) |

## Risks from the kit itself

| ID | Threat | Response | State | Evidence |
|---|---|---|---|---|
| K1 | The scanner misses cryptography and its report is read as complete | [Publish what it cannot find](coverage.md), and test the misses as well as the finds. The sample is small and planted by us, so this is not a detection rate | Tested | [test_coverage.py](../tests/test_coverage.py) |
| K2 | A scanned file attacks the scanner | Parse files only. Never import, run or decrypt them. Limit their size. Tests cover a set of hostile files, not every possible one | Tested | [test_scan_safety.py](../tests/test_scan_safety.py) |
| K3 | The scanner probes systems without permission | Connect to this machine only, unless the user adds `--allow-remote` | Tested | [test_tls_probe.py](../tests/test_tls_probe.py) |
| K4 | The inventory shows an attacker where the weak points are | Never write key material to a report. Tell users to treat reports as confidential | Tested | [test_scan_safety.py](../tests/test_scan_safety.py) |
| K5 | A secret is committed | Gitleaks scans the full history, after proving it catches a planted fake token. It finds known patterns only | Tested | [gitleaks_selftest.sh](../tools/gitleaks_selftest.sh) |
| K6 | A dependency or CI action is replaced with a malicious one | Pins by hash or commit, and a 7-day delay on version updates. This does not show that a pinned version is safe | Tested | [test_repo_policy.py](../tests/test_repo_policy.py) |
| K7 | Guidance rests on a withdrawn or replaced standard | CI compares each source with its publisher's page | Tested | [test_check_links.py](../tests/test_check_links.py) |
| K8 | Home-made cryptography slips in | CI looks for tell-tale constants and operations in Python code. This is a guard, not proof ([ADR 0003](adr/0003-no-home-made-cryptography.md)) | Tested | [test_no_homemade_crypto.py](../tests/test_no_homemade_crypto.py) |
| K9 | The ranking is read as a forecast or a compliance result | The user must supply the scenario year. The report says it is not a forecast and lists what it could not rank | Tested | [test_priorities.py](../tests/test_priorities.py) |

## Assumptions

- Nobody knows when a quantum computer able to break today's public-key
  cryptography will exist. The kit asks the user for a scenario and never
  forecasts a date.
- Symmetric ciphers and hash functions are far less affected
  (IR 8547, section 4.1.3). They are inventoried but not treated as
  quantum-vulnerable.
- Endpoints are trusted. If an attacker controls a machine, post-quantum
  cryptography does not help.

## Out of scope

- Side-channel attacks, hardware security modules and firmware.
- Whether an organisation meets a legal or regulatory duty.
- FIPS 140-3 validation of any library used here.
