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
| CSWP 48 | Mappings of Migration to PQC Project Capabilities to NIST Cybersecurity Framework 2.0 and to Security and Privacy Controls for Information Systems and Organizations | September 18, 2025 | [CSRC](https://csrc.nist.gov/pubs/cswp/48/mapping-migration-to-pqc-project-capabilities-to-r/ipd) |
| NIST transition schedule | Cryptographic Algorithm Transitions | Last Updated: December 30, 2026 | [CSRC](https://csrc.nist.gov/projects/crypto-transitions) |
| NIST statement | NIST Statement on Implications of Recent Research on Cryptographic Security | December 3, 2026 | [NIST](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security) |
| Joint statement | USG Follow-Up Joint Statement on Post Quantum Cryptography | December 30, 2026 | [NIST](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography) |
| RFC 10024 | Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3 | August 2026 | [RFC Editor](https://www.rfc-editor.org/rfc/rfc10024.txt) |

NIST's pages for FIPS 203 and FIPS 204 carry planning notes that list
corrections for a future revision. The August 2024 editions remain current.

CSWP 48 is an **initial public draft**. Only [the crosswalk](crosswalk.md) uses it.

CSWP 39-upd1 replaced the original December 2025 paper, which NIST withdrew on
June 29, 2026.

## Current dates

**The NIST transition schedule replaces the dates in IR 8547.** Use IR 8547 for
its concepts only. The main dates are now:

| When | What NIST says |
|---|---|
| Now | Elliptic curves smaller than 384 bits, including P-256 and Ed25519, are deprecated |
| After 2027 | Those curves are disallowed, except to process data that is already protected |
| After 2028 | Other quantum-vulnerable public-key algorithms, such as RSA and P-384, are deprecated |
| After 2032 | Quantum-vulnerable public-key algorithms are planned to be disallowed |

The joint statement comes from ODNI, ONCD, NSA, CISA and NIST. It names the
algorithms to move first and says what to weigh when ranking systems.
[How the ranking works](prioritisation.md) uses both.

## Confidence in the post-quantum standards

The NIST statement says that NIST assessed recent research and remains confident
in its post-quantum standards. It does not describe the research. Hybrid key
exchange is a hedge either way: X25519MLKEM768 is designed to stay secure as long
as either part does (RFC 10024, section 3; IR 8547, section 3.2).

## Cited through another source

These were not read directly. What this repository says about them comes from the
source in the last column.

| ID | Title | Date | Through |
|---|---|---|---|
| EO 14412 | Securing the Nation Against Advanced Cryptographic Attacks | June 22, 2026 | IR 8547 |
| M-26-15 | Execution of the Migration to Post-Quantum Cryptography | June 24, 2026 | IR 8547 |
| CSF 2.0 (CSWP 29) | The NIST Cybersecurity Framework (CSF) 2.0 | February 26, 2024 | CSWP 48 |
| SP 800-53 | Security and Privacy Controls for Information Systems and Organizations, Rev. 5 | September 2020, with later updates | CSWP 48 |

## Not read directly

These were not read when this list was made. Nothing in the kit depends on them.

| What | Date | Why it is listed |
|---|---|---|
| NSA advisory, [Immediate Actions to Push Toward Post-Quantum](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), and its [press release](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/) | December 2, 2026 | Reported to urge owners of national security systems to speed up their move, starting with an inventory. NSA's site refused access. The joint statement, which NSA co-issued and which was read, points to this advisory for specific actions |
| The research behind the NIST statement | November to December 2026 | The press reports theoretical weaknesses related to ML-KEM and ML-DSA that are not practical at the sizes in use. Neither the research nor its size limits were checked |

## Not used

CNSA 2.0 is not used. It targets US national security systems, and its current
edition could not be confirmed from NSA's own site.
