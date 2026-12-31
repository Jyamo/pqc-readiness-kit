# Architecture decision records

Each record states one decision, why it was made, and what evidence exists.

| ADR | Decision | Status |
|---|---|---|
| [0001](0001-prioritise-harvest-now-decrypt-later.md) | Protect long-lived secrets from harvest-now-decrypt-later first | Accepted |
| [0002](0002-crypto-agility.md) | Keep algorithm choices in configuration, and make the old choice refusable | Accepted |
| [0003](0003-no-home-made-cryptography.md) | Never implement cryptography | Accepted |
| [0004](0004-small-scanner.md) | Build a small scanner, and test it against planted findings | Accepted |
| [0005](0005-rank-by-rules.md) | Rank by explicit rules and NIST's own data, not by a score | Accepted |
| [0006](0006-enforce-hybrid-by-policy.md) | Enforce hybrid key exchange with two settings, and prove it on the wire | Accepted |
