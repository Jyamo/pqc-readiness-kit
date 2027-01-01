# Repository controls

These controls live partly in GitHub's settings, where CI cannot see them. This page
says what was on when it was last checked, and how that was checked.

**Last checked: January 1, 2027**, the day the repository became public.

| Control | Where it is defined | State | How it was checked |
|---|---|---|---|
| Branch ruleset | [.github/rulesets/main.json](../.github/rulesets/main.json) | On, including the CodeQL rule | The live ruleset was compared with the file, and they match |
| Private vulnerability reporting | GitHub settings, [SECURITY.md](../SECURITY.md) | On | Read from GitHub's API. The form was not opened from another account |
| Secret scanning and push protection | GitHub settings | On | Read from GitHub's API. No fake secret was pushed |
| CodeQL | [.github/workflows/codeql.yml](../.github/workflows/codeql.yml) | Runs on pull requests, on `main` and weekly | It has run on a pull request and on `main` |
| OpenSSF Scorecard | [.github/workflows/scorecard.yml](../.github/workflows/scorecard.yml) | Runs on `main` and weekly | It has run on `main` |

Changes to `main` go through a pull request. The gate must be green, commits must be
signed, and nobody can bypass the rules. A CodeQL alert blocks a merge if it is an error
or a security alert rated high or above. This is **not tested with a pull request that
raises a real CodeQL alert.**

If [main.json](../.github/rulesets/main.json) changes, GitHub does not notice. Send the
file again:

```bash
id=$(gh api repos/Jyamo/pqc-readiness-kit/rulesets --jq '.[] | select(.name == "main").id')
gh api --method PUT "repos/Jyamo/pqc-readiness-kit/rulesets/$id" --input .github/rulesets/main.json
```

## Code scanning alerts

Checked by the maintainer in GitHub on January 1, 2027. CI does not check this.

- **CodeQL:** no alerts.
- **Scorecard:** six alerts. Five were dismissed as "won't fix", each with a reason, and
  one was left open on purpose.

| Scorecard alert | State | Reason |
|---|---|---|
| Code-Review | Dismissed | Single maintainer |
| Branch-Protection | Dismissed | Single maintainer |
| Maintained | Dismissed | The repository is under 90 days old |
| Fuzzing | Dismissed | The project has no fuzzing |
| CII-Best-Practices | Dismissed | The project has no OpenSSF best-practices badge |
| SAST | Open | Expected to clear as CodeQL runs on more changes |

Dismissing an alert does not change the Scorecard score.

## Still to check

1. The link in [SECURITY.md](../SECURITY.md) opens a report form when signed in with a
   different account.
2. The weekly CodeQL and Scorecard runs happen on schedule.

## Setting the controls up on a copy

Run these as the owner of the public copy, with the `gh` CLI signed in. Replace
`OWNER/REPO`.

```bash
gh api --method PUT repos/OWNER/REPO/private-vulnerability-reporting
```

```bash
gh api --method PATCH repos/OWNER/REPO \
  -F 'security_and_analysis[secret_scanning][status]=enabled' \
  -F 'security_and_analysis[secret_scanning_push_protection][status]=enabled'
```

Apply the ruleset after CodeQL has reported once, because one rule needs its results:

```bash
gh api --method POST repos/OWNER/REPO/rulesets --input .github/rulesets/main.json
```
