# Sources

Every standard named in this repository must be listed here. CI reads the first
table, opens each page, and fails if the title or edition no longer matches or
if NIST has marked the publication as withdrawn. If a page cannot be reached, CI
reports "could not check" instead of passing it.

Short IDs and titles are used throughout. Explanations are in our own words.

## Read directly

| ID | Title | Edition | Page |
|---|---|---|---|
| FIPS 203 | Module-Lattice-Based Key-Encapsulation Mechanism Standard | August 13, 2024 | [CSRC](https://csrc.nist.gov/pubs/fips/203/final) |
| FIPS 204 | Module-Lattice-Based Digital Signature Standard | August 13, 2024 | [CSRC](https://csrc.nist.gov/pubs/fips/204/final) |
| FIPS 205 | Stateless Hash-Based Digital Signature Standard | August 13, 2024 | [CSRC](https://csrc.nist.gov/pubs/fips/205/final) |
| FIPS 140-3 | Security Requirements for Cryptographic Modules | March 22, 2019 | [CSRC](https://csrc.nist.gov/pubs/fips/140-3/final) |
| IR 8547 | Transition to Post-Quantum Cryptography Standards | October 2026 | [CSRC](https://csrc.nist.gov/pubs/ir/8547/final) |
| SP 800-227 | Recommendations for Key-Encapsulation Mechanisms | September 2025 | [CSRC](https://csrc.nist.gov/pubs/sp/800/227/final) |
| CSWP 39-upd1 | Considerations for Achieving Crypto Agility: Strategies and Practices | includes updates as of 06-29-2026 | [CSRC](https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final) |
| RFC 10024 | Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3 | August 2026 | [RFC Editor](https://www.rfc-editor.org/rfc/rfc10024.txt) |

NIST's pages for FIPS 203 and FIPS 204 carry planning notes that list
corrections for a future revision. The August 2024 editions remain current.

CSWP 39-upd1 replaced the original December 2025 paper, which NIST withdrew on
June 29, 2026.

**The dates in IR 8547 may change soon.** On December 3, 2026, NIST said it will
release a revised and more aggressive deprecation timeline
([NIST statement](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security)).
Until then, IR 8547 is the current edition.

## Cited through another source

These were not read directly. What this repository says about them comes from
IR 8547.

| ID | Title | Date |
|---|---|---|
| EO 14412 | Securing the Nation Against Advanced Cryptographic Attacks | June 22, 2026 |
| M-26-15 | Execution of the Migration to Post-Quantum Cryptography | June 24, 2026 |

## Not used

CNSA 2.0 is not used. It targets US national security systems, and its current
edition could not be confirmed from NSA's own site.
