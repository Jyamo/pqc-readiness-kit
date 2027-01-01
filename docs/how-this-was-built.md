# How this was built

## Who did what

- **Designed and decided by the maintainer.** They set the threat model, the controls
  and the rules for proof.
- **Drafted by AI.** Claude Code wrote most of the code, tests and docs to that design,
  and is named as co-author.
- **Reviewed by a second AI.** A separate Claude session reviewed each step before it
  was merged. It is the same family of model, so this is a second look, not an
  independent audit.

## The rules for proof

1. **Every claim is tested or labelled as not tested.** The list is in the
   [README](../README.md#what-is-tested).
2. **Ground truth came first.** The sample estate and its expected results were written
   before the scanner. Later changes to them are
   [listed](../estate/README.md#changes-made-after-the-scanner).
3. **Evidence is a second opinion.** TLS results are read from recorded bytes, not from
   what OpenSSL reports about itself.
4. **No home-made cryptography** ([ADR 0003](adr/0003-no-home-made-cryptography.md)).
5. **Sources are opened, not remembered.** CI compares editions, section numbers and
   dates with the publisher's own pages. What could not be opened is
   [labelled](sources.md#not-read-directly).

## How the tests were tested

Passing tests can still miss a fault. While building the scanner, the ranking, the TLS
demo and the crosswalk, parts of each were broken on purpose to see whether a test
would fail. Where that showed a real gap, a test was added.

This was done by hand. The breakages are **not in the repository** and CI does not
repeat them.

## What has not happened

- No independent human has audited the code or the guidance.
- The kit has not been used on a real organisation.
- Nothing was tested against nginx, browsers, load balancers or hardware modules.
- No library was checked for FIPS 140-3 validation.

[Lessons learned](lessons-learned.md) lists what went differently from expected.
