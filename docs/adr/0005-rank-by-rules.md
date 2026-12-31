# ADR 0005: Rank by rules and NIST's own data, not by a score

**Status:** Accepted

## Context

A numeric risk score looks exact but hides its weights. A reader cannot tell why
one system has 72 points and another 68.

Dates also move. On December 30, 2026, NIST replaced the dates in IR 8547, two
months after publishing it. Dates written into code or prose would already be
wrong.

## Decision

1. Findings are placed in three levels by [published rules](../prioritisation.md).
   Every row says which rules applied.
2. The kit supplies no year for a quantum computer. The user must give one.
3. NIST's statuses and dates are held as data, extracted from NIST's own file. CI
   fails when they no longer match.
4. What cannot be ranked is listed, never dropped.

## Consequences

- The levels are coarse. Two rows in the same level may differ in ways the rules
  do not see.
- A change by NIST turns CI red on work that has nothing to do with it. That is
  accepted, because a stale date is worse.
- The order inside a level is a judgement, not something NIST prescribes.

## Evidence

- [test_priorities.py](../../tests/test_priorities.py) tests each rule on its own,
  the order, and what is listed as not ranked.
- [test_schedule.py](../../tests/test_schedule.py) tests the dates and the check
  against NIST's file.
