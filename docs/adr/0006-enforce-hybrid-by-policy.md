# ADR 0006: Enforce hybrid key exchange with two settings, and prove it on the wire

**Status:** Accepted

## Context

Turning on a hybrid group does not mean that it is used. A server can offer it and
still accept classical clients, and neither side raises an error. Tests with
OpenSSL 3.5 also showed that a strict group list does not stop TLS 1.2 clients,
because static RSA and finite-field Diffie-Hellman do not use that list.

## Decision

1. A policy that requires hybrid sets **both** the group, X25519MLKEM768, and TLS
   1.3 as the minimum version.
2. A policy that only prefers hybrid separates it from the classical groups with a
   slash, so that the server asks for it even when the client offers X25519 first.
3. A test for the policy must include clients that should be **refused**, and show
   that the same clients connect when the policy allows them.
4. The result is read from recorded bytes. OpenSSL's own messages are compared with
   it, but are not the evidence.
5. Certificates stay classical. Key establishment and authentication can move
   separately (IR 8547, section 3.1.3).

## Consequences

- Policy 3 cuts off every client without hybrid support. An organisation must find
  those clients while policy 2 is running.
- The recorder reads only the unencrypted start of a connection. It implements no
  cryptography ([ADR 0003](0003-no-home-made-cryptography.md)).
- SecP256r1MLKEM768 and SecP384r1MLKEM1024 also exist (RFC 10024). The demo does
  not use them.

## Evidence

- [test_tls_demo.py](../../tests/test_tls_demo.py) runs every policy against every
  client.
- [test_wire.py](../../tests/test_wire.py) tests the reading of recorded bytes on
  its own.
