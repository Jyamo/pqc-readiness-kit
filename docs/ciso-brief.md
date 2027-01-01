# CISO brief

**Encrypted data recorded today can be opened once a large enough quantum computer
exists.** Nobody knows when that will be. Fix key exchange first, because every day
of waiting adds data that cannot be protected later.

## Why now

- **Recorded data cannot be protected afterwards.** What matters is how long it must
  stay secret, not when the computer arrives (IR 8547, section 3).
- **The dates are close.** NIST deprecates P-256 today and disallows it after 2027.
  RSA and P-384 are planned to follow after 2032. These dates apply to US federal
  use, and your own rules may differ. [Dates and sources](sources.md#current-dates).
- **Migration is slow.** Going from a new standard to full use can take 10 to 20 years (IR 8547, section 1).

## Decisions only you can make

| Decision | Why it cannot be delegated to a tool |
|---|---|
| How long each system's data must stay secret | This sets the order of work more than anything else |
| Which year to plan for | Nobody can forecast it. Try an early and a late one and see [what moves](prioritisation.md) |
| Who may approve a rollback, and for how long | Without an end date, a rollback becomes permanent |
| Which clients may be cut off, and when | Requiring hybrid refuses every client without it |
| What to do about suppliers and fixed hardware | These cannot be changed by configuration and need an end date of their own |

## What to ask for as proof

| You may hear | Ask for |
|---|---|
| "The scan is clean" | The list of [what the scan cannot see](coverage.md) |
| "Hybrid is enabled" | A test in which a classical client is **refused** ([ADR 0006](adr/0006-enforce-hybrid-by-policy.md)) |
| "We only allow the hybrid group" | The minimum TLS version as well. Without TLS 1.3, older clients still get in |
| "The migration is done" | A probe of the live service before and after, and the rollbacks still open |

## Where to start

1. Take an inventory of one important service, and give every unknown an owner.
2. Rank what was found, key exchange and signatures separately.
3. Move that service to *prefer* hybrid, and list the clients that do not use it.
4. Require hybrid only when that list is empty or accepted.

The [playbook](playbook.md) has the steps with a way back from each. The
[demo guide](demo-guide.md) shows them working on a sample estate.

## What this brief does not tell you

- What it will cost, or whether you meet a legal duty.
- When a quantum computer will exist.
- How to replace certificates. They are less urgent but take longer, so planning for
  them should not wait (IR 8547, section 3).
