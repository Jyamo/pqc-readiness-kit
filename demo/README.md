# Hybrid TLS demo

Moves one TLS server from classical to hybrid post-quantum key exchange by
changing its policy file, and shows what each policy accepts and refuses.

It uses OpenSSL 3.5's own test server and client, on this machine only. A small
recorder sits between them and keeps what an eavesdropper would see. The results
come from those recorded bytes, not from OpenSSL's messages.

## Run

Set up Python as in the main [README](../README.md#run-the-checks), then:

```bash
tools/build_openssl.sh "$PWD/.venv/openssl"
python demo/tls_demo.py --openssl .venv/openssl/bin/openssl
```

## Show

Every column is the same server, started with the same command. Only the policy
file differs.

| Client | `1-classical` | `2-hybrid-preferred` | `3-hybrid-required` | `flat-list` | `groups-only` |
|---|---|---|---|---|---|
| Modern: offers hybrid | X25519, after a retry | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 |
| Cautious: supports hybrid, offers X25519 first | X25519 | X25519MLKEM768, after a retry | X25519MLKEM768, after a retry | X25519 | X25519MLKEM768, after a retry |
| Classical, TLS 1.3 | X25519 | X25519 | Refused (handshake failure) | X25519 | Refused (handshake failure) |
| Old, TLS 1.2 | X25519, TLS 1.2 | X25519, TLS 1.2 | Refused (protocol version) | X25519, TLS 1.2 | Finite-field DH, TLS 1.2 |
| Old, TLS 1.2 with static RSA | Static RSA, TLS 1.2 | Static RSA, TLS 1.2 | Refused (protocol version) | Static RSA, TLS 1.2 | Static RSA, TLS 1.2 |
| Strict: uses policy 3 itself | Refused (handshake failure) | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 |

## Expect

| Policy | What to notice |
|---|---|
| [1-classical](policies/1-classical.cnf) | Every connection can be recorded now and broken later |
| [2-hybrid-preferred](policies/2-hybrid-preferred.cnf) | Clients that support hybrid get it. The others still connect, without protection against later decryption |
| [3-hybrid-required](policies/3-hybrid-required.cnf) | Classical clients are refused before any data is sent |

**Two mistakes look right and are not:**

- **[flat-list](mistakes/flat-list.cnf):** with colons only, a client that supports
  hybrid but first offers X25519 gets X25519. A slash after the hybrid group makes
  the server ask again. OpenSSL calls these
  [group tuples](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/).
- **[groups-only](mistakes/groups-only.cnf):** the group list looks strict, but TLS 1.2
  clients still connect with finite-field Diffie-Hellman or static RSA, which do
  not use that list. Requiring TLS 1.3 closes the gap. The kit's scanner warns about
  this file.

"After a retry" means that the server asked the client for a different key share.
It costs one extra round trip.

## Before enforcing: report only

Run this step while policy 2 is active and before moving to policy 3. It blocks
nothing. It lists each recorded connection that used a classical group or TLS 1.2,
which are the ones that policy 3 would refuse:

```bash
python demo/tls_demo.py --openssl .venv/openssl/bin/openssl --report-only
```

Expect:

- Classical, TLS 1.3: used X25519. Would be refused under policy 3
- Old, TLS 1.2: used X25519, TLS 1.2. Would be refused under policy 3
- Old, TLS 1.2 with static RSA: used Static RSA, TLS 1.2. Would be refused under policy 3

3 of 6 connections would be refused under policy 3.

A test checks that this list matches the clients that policy 3 really refuses.
Move to policy 3 when every client left on the list has been upgraded, or has been
accepted as cut off.

- **Run it under policy 2, not the flat list.** Under the flat list it would also
  blame a client that supports hybrid.
- **It sees only clients that connect while it runs.** One that connects once a
  month needs a month of recording.
- The demo knows its clients by name. A real service would have to record
  addresses or account names. That part is not built.

## Roll back

Start the server with policy 2 again. Nothing else changes. Record why, and set an
end date ([ADR 0002](../docs/adr/0002-crypto-agility.md)).

## What this proves

[tests/test_tls_demo.py](../tests/test_tls_demo.py) checks on every pull request
that:

- the server's answer names X25519MLKEM768 (code point 4588), and both key shares
  have the sizes given in RFC 10024;
- each classical client is refused under policy 3, sends no data, and does connect
  under policies 1 and 2;
- the report-only list under policy 2 matches the clients that policy 3 refuses;
- a client that follows policy 3 refuses a classical server;
- both mistakes really do what is described above;
- the kit's own probe finds classical key exchange before the migration and none
  after it.

## What this does not prove

- **Authentication is still classical.** The certificate uses RSA. Whoever can
  break RSA could impersonate the server, but could not read recorded traffic.
- **Other servers and clients are not tested.** The policy files use OpenSSL's
  configuration format. Whether a given product reads them is not tested.
- **Networks are not tested.** Hybrid makes the first client message larger, and
  some network equipment may handle that badly.
- **Speed is not measured.**
- OpenSSL as built here is not a FIPS 140-3 validated module.
