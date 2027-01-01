# Demo guide

Walks through the whole kit on one machine: find the cryptography, see what was
missed, rank it, move one service to hybrid key exchange, and prove it.

On every pull request, CI runs each command under **Run** and fails if a line under
**Expect** is missing from the output. Only part of each output is shown here.

## Set up

Follow [Run the checks](../README.md#run-the-checks) in the README as far as building
OpenSSL. Then, from the top folder of the repository:

```bash
export OPENSSL35="$PWD/.venv/openssl/bin/openssl" PYTHONPATH=src WORK="$(mktemp -d)"
```

Everything stays on this machine. The sample estate is fictional, and its keys are
made on the spot and protect nothing.

## 1. Take an inventory

**Run:**

```bash
python tools/prepare_estate.py "$WORK/estate"
python -m pqc_readiness scan "$WORK/estate" --cbom "$WORK/cbom.json"
```

**Show:** each finding names an algorithm, its use, how sure the scanner is, and where
it is. The same list is written as a CycloneDX CBOM file.

**Expect:**

```text
This list is not complete.
VULNERABLE  RSA                  key-establishment  high  archive/nginx.conf:10
-           X25519MLKEM768       key-establishment  high  partner/nginx.conf:10
32 files, 33 findings
No detector reads these files:
```

## 2. See what it missed

**Run:**

```bash
python tools/coverage_report.py --check
grep -E '^\| (Found|Partly|Missed|Total) ' docs/coverage.md
grep '| Missed |' docs/coverage.md
```

**Show:** every planted item is listed with its result, including the ones the scanner
cannot see. The first command fails if the page no longer matches a fresh scan.

**Expect:**

```text
| Found | 24 |
| Partly | 6 |
| Missed | 4 |
| Total | 34 |
The algorithm is chosen at run time
Compiled code is not analysed
Encrypted data files are not analysed
The key and its algorithm exist only in the key service
```

## 3. Rank what to move first

**Run:**

```bash
for year in 2035 2070; do
  python -m pqc_readiness prioritise "$WORK/estate" --systems examples/systems.toml \
    --scenario-year "$year" --today 2027-01-01 | grep 'archive/.*:1[01]'
done
```

**Show:** the scenario year is your input. The archive's static RSA key exchange comes
first in both runs, because NIST already disallows it. The archive's backup key is
urgent only if a quantum computer arrives while the data must still be secret.

**Expect:**

```text
| 1 | Now | Customer archive | RSA | Disallowed
| 2 | Now | Customer archive | RSA-3072 | Acceptable
| 1 | Now | Customer archive | RSA | Disallowed
| Plan | Customer archive | RSA-3072 | Acceptable
```

## 4. Move one server to hybrid

**Run:**

```bash
python demo/tls_demo.py --openssl "$OPENSSL35"
```

**Show:** every column is the same server with a different policy file. The results are
read from the recorded bytes. The [TLS demo page](../demo/README.md) explains each
column, and the two mistakes on the right.

**Expect:**

```text
| Modern: offers hybrid | X25519, after a retry | X25519MLKEM768 | X25519MLKEM768 |
| Classical, TLS 1.3 | X25519 | X25519 | Refused (handshake failure) |
| Old, TLS 1.2 | X25519, TLS 1.2 | X25519, TLS 1.2 | Refused (protocol version) |
```

## 5. Report before enforcing

**Run:**

```bash
python demo/tls_demo.py --openssl "$OPENSSL35" --report-only
```

**Show:** nothing is blocked. The list names the clients that would lose access.

**Expect:**

```text
- Classical, TLS 1.3: used X25519. Would be refused under policy 3
- Old, TLS 1.2: used X25519, TLS 1.2. Would be refused under policy 3
- Old, TLS 1.2 with static RSA: used Static RSA, TLS 1.2. Would be refused under policy 3
3 of 6 connections would be refused under policy 3.
```

## 6. Catch a policy that only looks strict

**Run:**

```bash
python -m pqc_readiness scan demo | grep -A 1 'groups-only'
```

**Show:** this file names only a hybrid group, yet TLS 1.2 clients can still connect
without it.

**Expect:**

```text
X25519MLKEM768       key-establishment  high  mistakes/groups-only.cnf
UNKNOWN     not identified
TLS 1.2 still allowed, so classical key exchange remains possible
```

## 7. Prove the move, and the way back

**Run:**

```bash
pytest -v tests/test_tls_demo.py -k "probe_shows or rolling_back or authentication"
```

**Show:** the probe finds classical key exchange before the move and none after it.
Rolling back restores the clients that were cut off. Authentication is still
classical, and a test says so.

**Expect:**

```text
test_rolling_back_restores_the_clients_that_were_cut_off PASSED
test_rolling_back_to_policy_2_keeps_hybrid_and_policy_1_does_not
test_probe_shows_the_migration_worked PASSED
test_authentication_is_still_classical PASSED
```

## What this does not show

- **Your own systems.** The estate is small and planted by the same people who wrote
  the scanner.
- **Other servers or real networks.** Only OpenSSL's test server and client are used.
- **Post-quantum certificates, or speed.** Neither is covered.
