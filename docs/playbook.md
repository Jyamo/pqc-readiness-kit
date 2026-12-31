# Migration playbook

Moves one service at a time from classical to hybrid post-quantum key exchange.
Every step says when to go on and how to go back.

This is the kit's own approach, not a NIST procedure. The TLS steps are tested with
OpenSSL's test server and client only. Try them on a copy of your service first.

| Policy | What it does |
|---|---|
| [1](../demo/policies/1-classical.cnf) | Classical only. The starting point |
| [2](../demo/policies/2-hybrid-preferred.cnf) | Hybrid for clients that support it. The others still connect |
| [3](../demo/policies/3-hybrid-required.cnf) | Hybrid only. The others are refused |

**Change servers before clients.** A client that already requires hybrid is refused
by a server that is still on policy 1.

## Step 1: Decide who owns it

- **Do:** name one person who can approve a rollback. Agree a scenario year and how
  long clients without hybrid will be tolerated.
- **Go on when:** all three are written down.
- **Roll back:** nothing has changed yet.
- **Evidence:** Not tested. This is a process.

## Step 2: Take an inventory

- **Do:** scan code, settings, keys and certificates, and probe the live service.
  Keep the output. Step 8 compares against it.
- **Go on when:** every item listed as unknown or partial has an owner.
- **Roll back:** nothing has changed yet.
- **Evidence:** [scanner guide](scanner.md), and [what it cannot find](coverage.md).

## Step 3: Rank

- **Do:** describe your systems and [rank them](prioritisation.md). Start with
  recorded traffic that must stay secret longest.
- **Go on when:** the owner agrees with the first service on the list.
- **Roll back:** nothing has changed yet.
- **Evidence:** [test_priorities.py](../tests/test_priorities.py)

## Step 4: Check the path

- **Do:** confirm that the TLS library supports X25519MLKEM768 at both ends. Then
  send hybrid connections through the real load balancers, firewalls and inspection
  devices. The client's first message grows from 287 to 1,471 bytes in the demo,
  and 1,460 bytes is the usual limit for one packet. Equipment that expects one
  packet may drop the connection.
- **If you need FIPS 140-3:** check which part of the hybrid must come from a
  validated module. RFC 10024, section 5 explains it for each group.
- **Go on when:** hybrid connections work from every network your clients use.
- **Roll back:** stop the trial. The service itself has not changed.
- **Evidence:** the message size is checked in
  [test_tls_demo.py](../tests/test_tls_demo.py). Networks are not tested.

## Step 5: Prefer hybrid

- **Do:** move the server to policy 2.
- **Go on when:** clients that support hybrid get it, and nobody has lost access.
- **Roll back:** return to policy 1. This is the only step where that is right.
- **Evidence:** [test_tls_demo.py](../tests/test_tls_demo.py)

## Step 6: Report only

- **Do:** keep policy 2 and list every connection that policy 3 would refuse.
  Upgrade those clients. Run it long enough to catch the ones that connect rarely.
- **Go on when:** each client still on the list has been accepted as cut off, by
  name, by the owner from step 1.
- **Roll back:** nothing is blocked, so there is nothing to undo.
- **Evidence:** the [demo guide](../demo/README.md#before-enforcing-report-only) and
  [test_tls_demo.py](../tests/test_tls_demo.py)

## Step 7: Require hybrid

- **Do:** move the server to policy 3. Set both lines, the group and TLS 1.3. With
  the group alone, TLS 1.2 clients still get in.
- **Go on when:** only clients accepted in step 6 are refused.
- **Roll back:** return to policy 2, as described below.
- **Evidence:** [test_tls_demo.py](../tests/test_tls_demo.py)

## Step 8: Prove it and keep it

- **Do:** probe and scan again, and compare with step 2. Repeat on a schedule, and
  whenever the policy file changes.
- **Go on when:** the probe finds no classical key exchange. Then take the next
  service from step 3.
- **Roll back:** if classical key exchange has returned, treat it as an unrecorded
  rollback. Find out who changed what.
- **Evidence:** the before-and-after probe is in
  [test_tls_demo.py](../tests/test_tls_demo.py). The schedule is not tested.

## Rolling back from policy 3

**Go back to policy 2, not to policy 1.** Tests show the difference:

| After returning to | Clients that were cut off | Clients that support hybrid |
|---|---|---|
| Policy 2 | Connect again | Keep hybrid |
| Policy 1 | Connect again | Lose hybrid, and those that require it are refused |

- **Roll back when** clients that were not on the step 6 list are refused.
- **Do not roll back for one known client.** Give it a separate endpoint on policy 2
  and leave the rest on policy 3. This is advice and is not tested.
- **A rollback cannot be fully undone.** Classical traffic recorded while it lasts
  stays exposed. That is why it needs an end date.

Record each rollback where configuration changes are reviewed:

| Field | Example |
|---|---|
| System and change | Partner gateway, policy 3 to policy 2 |
| When and why | 2027-03-04, two partners refused that were not in the report |
| Approved by | The owner from step 1 |
| End date | 2027-03-18 |
| Needed to go forward | Both partners upgraded and gone from the report |

Nothing in the kit enforces the end date.

## What these steps do not move

| What | Why | What to do meanwhile |
|---|---|---|
| Certificates and signatures | They are at risk only once a quantum computer exists, and need new certificates across the whole chain | Keep them in the inventory and ranked |
| Stored data | Changing TLS does not touch it. Encrypting it again does not protect copies already taken | Rank by how long it must stay secret |
| SSH, VPN, email and other protocols | Each needs its own hybrid design. The one used here is specific to TLS 1.3 (RFC 10024, section 6) | Keep them in the inventory |
| Fixed hardware and supplier products | The algorithm cannot be changed by configuration | List them as exceptions with an end date, and ask the supplier for one |

[The crosswalk](crosswalk.md) shows how this relates to published guidance.
