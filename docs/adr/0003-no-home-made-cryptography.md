# ADR 0003: No home-made cryptography

**Status:** Accepted

## Context

Cryptographic code can give correct answers and still be unsafe, for example by
leaking secrets through timing. New post-quantum implementations carry extra
risk of this kind (IR 8547, section 3.2). A reference kit is also likely to be
copied, so any shortcut here would spread.

## Decision

1. The kit never implements a cryptographic algorithm, not even as an example.
2. Key exchange, signatures, encryption and hashing come from OpenSSL, or from a
   maintained library that wraps an established implementation.
3. Library versions are pinned. Post-quantum support is confirmed from the
   project's own release notes before the kit relies on it.
4. If a library lacks a feature, the kit leaves that feature out and says so.

## Consequences

- The kit can show only what its libraries support.
- Using an established library is not the same as using a FIPS 140-3 validated
  module. The kit makes no validation claim.
- The scanner may *recognise* cryptography in files. Recognising it does not
  mean implementing it.

## Evidence

- [no_homemade_crypto.py](../../tools/no_homemade_crypto.py) looks in the
  repository's Python code for well-known algorithm constants, modular
  exponentiation and telling function names.
- [test_no_homemade_crypto.py](../../tests/test_no_homemade_crypto.py) shows
  that it reports planted examples and ignores ordinary code.

This is a guard, not proof. It covers Python only and can be evaded. Review is
still needed.
