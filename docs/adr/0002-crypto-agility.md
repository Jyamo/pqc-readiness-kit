# ADR 0002: Design for crypto agility

**Status:** Accepted

## Context

CSWP 39-upd1 describes crypto agility as being able to replace cryptographic
algorithms while systems keep running securely. The post-quantum move will not
be the last such change. Hybrids may be replaced later, and a new algorithm may
turn out to have a flaw.

Adding a new algorithm is only half the job. If the old one is still accepted, a
peer can keep using it and nobody notices.

## Decision

1. **Algorithms are named in configuration, not in code.** Changing one must not
   need a code change.
2. **The old choice must be refusable.** A policy can require the new algorithm
   and reject peers that do not offer it.
3. **The inventory is the starting point.** A migration begins and ends with a
   scan, so that the change can be shown and not just claimed.
4. **Every migration step has a rollback.** A rollback is a recorded
   configuration change with an end date, not a permanent exception.

## Consequences

- Strict policy breaks old clients. The playbook must find them before the
  policy is enforced.
- Configuration becomes security-sensitive and needs review like code.
- Algorithms fixed in hardware or in a supplier's product cannot be changed this
  way. They must be tracked as exceptions.

## Evidence

- [test_tls_demo.py](../../tests/test_tls_demo.py) starts one server with different
  policy files. The key exchange changes through configuration alone, and
  classical-only clients are refused when the policy requires hybrid.
- The same tests roll back from the strict policy to the earlier one. The
  [playbook](../playbook.md) has the steps.
- Rollback records and end dates are a process. They are not tested.
