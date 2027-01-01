# Lessons learned

What building this kit showed. Each lesson links to the file or test behind it.

## About migrating

**A strict group list does not make TLS strict.** With only a hybrid group allowed, TLS
1.2 clients still connected, using key exchange that ignores the list. TLS 1.3 must be
the minimum version too.
See [the mistake](../demo/mistakes/groups-only.cnf) and
[the test](../tests/test_tls_demo.py).

**A client that supports hybrid may not get it.** If it offers X25519 first, a plain
list lets the server accept that, and nothing reports an error.
See [the mistake](../demo/mistakes/flat-list.cnf) and
[ADR 0006](adr/0006-enforce-hybrid-by-policy.md).

**Rolling back all the way makes things worse.** Returning to a classical policy
refuses the clients that had already moved to requiring hybrid. One step back is
enough. See [the playbook](playbook.md#rolling-back-from-policy-3).

**The worst finding was an old cipher setting.** TLS with static RSA has no forward
secrecy, so one broken key opens all recorded traffic. It ranks above everything else
in the sample estate. See [the ranked example](example-priorities.md).

## About finding cryptography

**"Unknown" is a result.** A configuration that leaves out its ciphers or groups depends
on defaults that the file does not show. Reporting it as safe, or not at all, would be
wrong. See [the coverage table](coverage.md).

**A file and a live service can disagree.** At first, the scanner called the strict-looking
group list hybrid while the probe showed static RSA being accepted. The scanner now
warns about that file, and the kit still uses both.
See [the scanner guide](scanner.md#limits).

**The scanner is a target.** One crafted key with a very large number kept it busy for
over 100 seconds, because the library was checking that the key was sound. The scanner
needs only the size, so it now skips that check.
See [the test](../tests/test_scan_safety.py).

## About evidence

**Dates expire faster than documents.** NIST replaced the dates in IR 8547 within three
months of publishing it. The kit now compares its dates with NIST's data on every pull
request. See [the sources](sources.md#current-dates) and
[the check](../tools/nist_schedule.py).

**Citations need tests too.** One reference pointed to the wrong section of an RFC and
looked perfectly reasonable. CI now opens each cited document and checks that the
section exists. It cannot check that the section says what we claim.
See [the check](../tools/crosswalk.py).

**Passing tests were not enough.** When the scanner was broken on purpose, two of the
faults went unnoticed. Both now have a test. See [how this was built](how-this-was-built.md).
