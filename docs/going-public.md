# Going public

The repository stays private until the hybrid TLS demo is merged and the
maintainer decides to publish it. These controls are in the repository already
but are **not active until public**, because GitHub does not offer them on this
private repository.

| Control | Where it is defined | State while private |
|---|---|---|
| Branch ruleset | [.github/rulesets/main.json](../.github/rulesets/main.json) | Not applied. The gate runs, but nothing blocks a merge when it is red |
| Code scanning | [.github/workflows/codeql.yml](../.github/workflows/codeql.yml) | Job is skipped |
| OpenSSF Scorecard | [.github/workflows/scorecard.yml](../.github/workflows/scorecard.yml) | Job is skipped |
| Private vulnerability reporting | [SECURITY.md](../SECURITY.md) | Link does not work |

None of these four has been tested on GitHub yet. Steps 2 to 6 are the test.

## Steps

Run these as the repository owner, with the `gh` CLI signed in.

1. Make the repository public in **Settings → General → Danger Zone**.

2. Turn on private vulnerability reporting:

   ```bash
   gh api --method PUT repos/Jyamo/pqc-readiness-kit/private-vulnerability-reporting
   ```

3. Turn on secret scanning and push protection:

   ```bash
   gh api --method PATCH repos/Jyamo/pqc-readiness-kit \
     -F 'security_and_analysis[secret_scanning][status]=enabled' \
     -F 'security_and_analysis[secret_scanning_push_protection][status]=enabled'
   ```

4. Push or merge a change to `main`. Check that the CodeQL and Scorecard jobs
   ran and were not skipped.

5. Apply the ruleset. Do this after CodeQL has reported once, because the
   ruleset requires its results:

   ```bash
   gh api --method POST repos/Jyamo/pqc-readiness-kit/rulesets --input .github/rulesets/main.json
   ```

6. Check each control:
   - A pull request with a failing test cannot be merged.
   - The link in [SECURITY.md](../SECURITY.md) opens a report form when signed
     in with a different account.
   - The README badges show results.
   - After a week, the scheduled CodeQL and Scorecard runs were not skipped.
     The jobs read the repository's visibility from the event, and this has not
     been tested for scheduled runs.

7. Empty the `PRIVATE_FOR_NOW` list in
   [tools/check_links.py](../tools/check_links.py), so that CI checks the links
   to this repository too.

8. Remove the "not active until public" labels from [README.md](../README.md),
   [SECURITY.md](../SECURITY.md), the two workflows and this page.
