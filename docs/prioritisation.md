# How the ranking works

The ranking takes the scanner's findings, a short description of your systems and
a scenario year, and lists what to migrate first. It uses rules you can check by
hand. There is no score.

It is planning help. It is not a forecast and not a compliance result.

## Run

```bash
python tools/prepare_estate.py /tmp/estate
PYTHONPATH=src python -m pqc_readiness prioritise /tmp/estate \
  --systems examples/systems.toml --scenario-year 2035
```

**You choose the scenario year.** It is the year from which you want to assume a
quantum computer can break today's public-key cryptography. Nobody knows the real
year, so the kit has no default. Try an early one and a late one, and see what
moves.

[The sample estate, ranked](example-priorities.md) shows a full result.

## What you describe

One entry per system, as in [examples/systems.toml](../examples/systems.toml):

| Field | Question |
|---|---|
| `paths` | Which folders of the scan belong to it? |
| `secret_years` | How long must data sent or stored today stay secret? |
| `trust_years` | How long must a signature made today be trusted? |
| `migration_years` | How long will the move take? |
| `internet_facing` | Can anyone on the internet reach it? |
| `high_value` | Would its loss seriously hurt the organisation? |

## The rules

Key establishment and signatures are listed separately
([ADR 0001](adr/0001-prioritise-harvest-now-decrypt-later.md)). Recorded traffic
can be broken later. A signature can be forged only once the algorithm is broken.

**Now**, if either is true:

1. NIST already disallows the algorithm for new use.
2. Today, plus the migration time, plus the time the data must stay secret (or
   the signature must be trusted), runs past the start of the scenario year. This
   is the test described in IR 8547, section 3.

**Next**, if any is true:

1. NIST deprecates the algorithm today.
2. The migration would end after NIST's last day for the algorithm.
3. NIST's schedule has no entry for it.

**Plan** covers every other quantum-vulnerable algorithm. It still has to move.

Within a level, the order is: NIST status, internet-facing first, high value
first, then the longest-lived data or signature. The joint statement of
December 30, 2026 gives the same factors: the algorithm, the system's value and
its exposure, long-term data, and time to migrate. The exact order is our choice.

## Where the dates come from

NIST publishes its transition schedule as data. The kit keeps a small extract in
[nist_schedule.json](../src/pqc_readiness/nist_schedule.json). CI compares it with
NIST's file, so a change by NIST turns CI red until someone reviews it. The main
dates are in [sources](sources.md).

Two results may surprise:

- **TLS with static RSA key exchange is already disallowed.** It uses an old
  padding scheme that NIST's key-establishment standard does not include. It is
  also the worst case for recorded traffic, because one server key opens all of it.
- **P-256 and Ed25519 come before RSA.** NIST deprecates them today because of
  recent mathematical results, not only because of quantum computers.

## Post-quantum and hybrid algorithms

They are not ranked, because a quantum computer is not expected to break them.

- NIST assessed recent research and said on December 3, 2026 that it remains
  confident in its post-quantum standards.
- X25519MLKEM768 is designed to stay secure as long as either part does
  (RFC 10024). A flaw in one part alone would not expose recorded traffic.
- X25519 alone is treated like P-256. Inside a hybrid it can stay. NIST's schedule
  lets a disallowed algorithm remain one input to a hybrid if another input is an
  approved key-establishment scheme, such as ML-KEM.

## Limits

- The result is only as good as your description and the scan. Findings the
  scanner cannot name are listed separately, and **any of them could belong at
  the top**.
- If the size or curve is not known, the most favourable NIST entry is used and
  the row says so. If the use is not known, key establishment is assumed, unless
  the system has nothing to keep secret.
- NIST's schedule does not name X25519. Treating it like P-256 is our reading of
  NIST's summary, which covers curves smaller than 384 bits.
- NIST's schedule applies to US federal use of NIST-approved algorithms. Your own
  rules may differ.
- TLS probe results are not ranked.
- Weaknesses that have nothing to do with public keys, such as SHA-1, are not
  ranked.
