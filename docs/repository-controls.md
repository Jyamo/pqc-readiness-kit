# Repository controls

These controls live partly in GitHub's settings, where CI cannot see them. This page
says what was on when it was last checked, and how that was checked.

**Last checked: January 1, 2027**, the day the repository became public.

| Control | Where it is defined | State | How it was checked |
|---|---|---|---|
| Branch ruleset | [.github/rulesets/main.json](../.github/rulesets/main.json) | On, **except the CodeQL rule** | The live ruleset was compared with the file |
| Private vulnerability reporting | GitHub settings, [SECURITY.md](../SECURITY.md) | On | Read from GitHub's API. The form was not opened from another account |
| Secret scanning and push protection | GitHub settings | On | Read from GitHub's API. No fake secret was pushed |
| CodeQL | [.github/workflows/codeql.yml](../.github/workflows/codeql.yml) | Runs on pull requests, on `main` and weekly | Its first run was on a pull request |
| OpenSSF Scorecard | [.github/workflows/scorecard.yml](../.github/workflows/scorecard.yml) | Runs on `main` and weekly | Not yet. It had not run by this date |

**Until the CodeQL rule is added, a CodeQL alert does not block a merge.** Everything
else in the file applies: changes go through a pull request, the gate must be green,
commits must be signed, and nobody can bypass the rules.

## Still to do

1. Add the CodeQL rule by sending the file again. Do it once CodeQL has reported on
   `main`:

   ```bash
   id=$(gh api repos/Jyamo/pqc-readiness-kit/rulesets --jq '.[] | select(.name == "main").id')
   gh api --method PUT "repos/Jyamo/pqc-readiness-kit/rulesets/$id" --input .github/rulesets/main.json
   ```

2. Check that the link in [SECURITY.md](../SECURITY.md) opens a report form when signed
   in with a different account.
3. Check that the Scorecard badge in the README shows a score.
4. After a week, check that the scheduled CodeQL and Scorecard runs happened.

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
