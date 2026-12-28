# Security policy

## Reporting a vulnerability

Please report privately through GitHub:
**[Report a vulnerability](https://github.com/Jyamo/pqc-readiness-kit/security/advisories/new)**.
Do not open a public issue.

> **Not active until public.** GitHub offers private reporting only on public
> repositories. Turning it on is a step in [docs/going-public.md](docs/going-public.md).

Say what is affected, how to reproduce it, and what an attacker could gain.
This is a personal project with no guaranteed response time.

## Scope

- In scope: the code, workflows and guidance in this repository.
- Out of scope: vulnerabilities in the libraries it uses, such as OpenSSL.
  Report those to the project concerned.

Only the latest commit on `main` is supported. This is a reference kit, not a
product. Do not use its sample configurations in production without your own review.

## Secrets

The repository must never contain real secrets. CI scans the full history with
Gitleaks on every pull request.
