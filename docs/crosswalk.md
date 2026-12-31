# Standards crosswalk

Shows which published guidance each part of the kit relates to, and where the kit
does nothing. **It is not a compliance result.** Using the kit does not satisfy any
standard or control listed here.

- **Tested:** a test covers what the third column says, and nothing more.
- **Not tested:** the kit relies on it or advises it, without a test.
- **Not covered:** the kit does not address it.

Editions are in [sources](sources.md). On every pull request, CI opens each document
and checks that the section still has the number and title given here.

## Post-quantum guidance

| Source | Section | What the kit does | State | Evidence |
|---|---|---|---|---|
| IR 8547 | 3 Migration Considerations | Ranks a system first when its migration time plus secrecy time runs past the scenario year | Tested | [test_priorities.py](../tests/test_priorities.py) |
| IR 8547 | 3.1.1 Code Signing | Finds and ranks some signing keys. Does not change how devices verify code | Not covered | None |
| IR 8547 | 3.1.2 User and Machine Authentication | Finds and ranks it. The demo's certificate stays classical | Not covered | None |
| IR 8547 | 3.1.3 Network Security Protocols | Moves TLS key exchange first, and separately from authentication | Tested | [test_tls_demo.py](../tests/test_tls_demo.py) |
| IR 8547 | 3.1.4 Email and Document Signing and Encryption | Nothing | Not covered | None |
| IR 8547 | 3.2.1 Hybrid Key-Establishment Techniques | Negotiates X25519MLKEM768 through OpenSSL | Tested | [test_tls_demo.py](../tests/test_tls_demo.py) |
| IR 8547 | 3.2.2 Hybrid Digital Signature Techniques | Nothing | Not covered | None |
| IR 8547 | 4.1.2 Key Establishment | Uses NIST's newer transition schedule in place of the dates here | Tested | [test_schedule.py](../tests/test_schedule.py) |
| FIPS 203 | 8 Parameter Sets | Checks that ML-KEM-768 keys and ciphertexts on the wire have the right size. Does not test the algorithm | Tested | [test_tls_demo.py](../tests/test_tls_demo.py) |
| FIPS 204 | Whole document | Recognises ML-DSA keys in a scan. Does not use them | Tested | [test_coverage.py](../tests/test_coverage.py) |
| FIPS 205 | Whole document | Nothing | Not covered | None |
| FIPS 140-3 | Whole document | Nothing. No library used here was checked for validation | Not covered | None |
| SP 800-227 | 3.1 Compliance With NIST Standards and Validation | Nothing | Not covered | None |
| SP 800-227 | 4.6 Multi-Algorithm KEMs and PQ/T Hybrids | Relies on OpenSSL to combine the two parts | Not tested | None |
| RFC 10024 | 4.1 Client Share | Checks the size of the client's key share | Tested | [test_tls_demo.py](../tests/test_tls_demo.py) |
| RFC 10024 | 4.2 Server Share | Checks the size of the server's key share | Tested | [test_tls_demo.py](../tests/test_tls_demo.py) |
| RFC 10024 | 6 Security Considerations | Relies on OpenSSL for random numbers and side-channel protection | Not tested | None |
| RFC 10024 | 7.1 X25519MLKEM768 | Reads the group's number from the recorded answer | Tested | [test_tls_demo.py](../tests/test_tls_demo.py) |
| CSWP 39-upd1 | 3.2.1 Preserving Protocol Interoperability | Lists the clients that enforcement would cut off, before enforcing | Tested | [test_tls_demo.py](../tests/test_tls_demo.py) |
| CSWP 39-upd1 | 3.2.3 Integrity for Algorithm Negotiation | Relies on TLS 1.3 to detect tampering with the offer | Not tested | None |
| CSWP 39-upd1 | 4.5 Hardware | Nothing | Not covered | None |
| CSWP 39-upd1 | 4.6 Using a Crypto Gateway for Legacy Systems | Nothing | Not covered | None |
| CSWP 39-upd1 | 5.2 Crypto Security Policy Enforcement | Puts the policy in a file that refuses classical key exchange | Tested | [test_tls_demo.py](../tests/test_tls_demo.py) |
| CSWP 39-upd1 | 5.3 Technology Supply Chains | The [playbook](playbook.md) says to list supplier products as exceptions | Not tested | None |

## Security frameworks

NIST has a draft, CSWP 48, that maps post-quantum migration tools to the
Cybersecurity Framework 2.0 and SP 800-53 Rev. 5. This table reuses its
relationships. Matching a part of this small kit to a type of tool in the draft is
our own judgement.

**This rests on a draft from September 2025.** Check for a final version before
relying on it.

| Part of the kit | Type of tool in CSWP 48 | CSF 2.0 | SP 800-53 | Evidence |
|---|---|---|---|---|
| [Scanner](scanner.md) | Cryptographic Data Collection Tools | ID.AM-02 | CM-8 | [test_coverage.py](../tests/test_coverage.py) |
| CBOM file | Cryptographic Inventory Tools | ID.AM-02 | CM-8 | [test_scan_safety.py](../tests/test_scan_safety.py) |
| [Ranking](prioritisation.md) | Cryptographic Analytics Tools | ID.RA-01 | RA-3 | [test_priorities.py](../tests/test_priorities.py) |
| [TLS demo](../demo/README.md) | Quantum-Ready Cryptographic Service Implementations | PR.DS-02 | SC-8 | [test_tls_demo.py](../tests/test_tls_demo.py) |

The evidence shows that the kit's part works as described. It does not show that a
control is met. The draft lists more relationships than these. Only the closest one
per framework is shown.
