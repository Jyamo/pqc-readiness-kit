# ADR 0004: A small scanner, tested against planted findings

**Status:** Accepted

## Context

An inventory is the first step of a migration. Established tools already build
one. [CBOMkit](https://github.com/cbomkit/cbomkit), for example, scans source
code, folders and container images and writes a CycloneDX file. What a reader
often cannot see is what such a tool *missed*.

## Decision

1. The kit has its own small scanner. Its purpose is to show the approach and to
   be exact about its coverage.
2. The docs tell readers to use an established tool in production.
3. The result is compared with a [ground truth](../../estate/ground-truth.yaml)
   that was written first and includes items the scanner is expected to miss.
   Any difference fails CI, in either direction.
4. Where the scanner cannot name an algorithm, it says "unknown". It does not
   guess from version defaults.
5. The output is CycloneDX 1.7, so it can be used by other tools.

## Consequences

- The scanner knows few languages and formats, and will stay that way.
- A perfect match with the ground truth is not a detection rate. The items were
  planted by the same people who wrote the scanner.
- CBOMkit was not run on the sample estate, so the two are not compared.

## Evidence

- [test_coverage.py](../../tests/test_coverage.py) makes the comparison, and
  shows that removing any planted finding makes it fail.
- [test_scan_safety.py](../../tests/test_scan_safety.py) scans hostile files.
- [coverage.md](../coverage.md) is generated from the scan.
