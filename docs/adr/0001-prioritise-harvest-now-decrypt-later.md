# ADR 0001: Prioritise harvest-now-decrypt-later

**Status:** Accepted

## Context

An attacker can record encrypted data today and decrypt it once a capable
quantum computer exists. Any data that must stay secret until then is already
exposed. IR 8547 (section 3) describes this threat and gives a simple test. Add
the years the data must stay secret to the years the migration will take. If the
total runs past the arrival of such a computer, the migration is late.

Signatures differ. A forged signature is useful only once the quantum computer
exists, so recording signatures today gains nothing. IR 8547 still calls their
migration urgent because it takes longer and is more complex.

The two can move separately. In modern network protocols, the key-establishment
key and the authentication key are usually different (IR 8547, section 3.1.3).

## Decision

1. Rank **key establishment that protects long-lived confidential data** first.
2. Rank signatures separately, by how long each one must be trusted. Root
   certificates and firmware-signing keys come before short-lived certificates.
3. Take the quantum computer's arrival as an input from the user. The kit does
   not supply a default forecast.
4. Demonstrate the first migration step with hybrid key exchange in TLS 1.3,
   using X25519MLKEM768 (RFC 10024). It combines a classical exchange with
   ML-KEM-768, the parameter set IR 8547 recommends as the default.

## Consequences

- The demo protects recorded traffic. It does **not** make authentication
  post-quantum, because its certificates stay classical.
- Migrating now does not protect data that has already been collected.
- Hybrid adds complexity, and IR 8547 (section 3.2) expects most hybrids to be
  temporary. A second migration may follow, which is why
  [ADR 0002](0002-crypto-agility.md) matters.

- A quantum computer is not the only pressure. NIST and other US agencies now ask
  for a faster move away from P-256 and similar curves because of new
  mathematical results. [ADR 0005](0005-rank-by-rules.md) adds that to the ranking.

## Evidence

- [test_priorities.py](../../tests/test_priorities.py) covers the ranking rules.
- [test_tls_demo.py](../../tests/test_tls_demo.py) covers the hybrid key exchange.
