#!/usr/bin/env bash
# Show that the secret scan can fail: commit a random fake token to a throwaway
# repository and require Gitleaks to report it, then require a clean pass on a
# repository without one.
set -euo pipefail

gitleaks=${1:?usage: gitleaks_selftest.sh <path to gitleaks>}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

make_repo() {
  git init --quiet "$1"
  printf '%s\n' "$2" >"$1/settings.txt"
  git -C "$1" add settings.txt
  git -C "$1" -c user.name=selftest -c user.email=selftest@example.invalid \
    -c commit.gpgsign=false commit --quiet --message selftest
}

# Built at run time so that no token-shaped string is ever committed here.
fake="ghp_$(python3 -c 'import secrets, string; print("".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36)))')"
make_repo "$work/planted" "token = $fake"
make_repo "$work/clean" "token = none"

status=0
"$gitleaks" git --no-banner --redact --exit-code 42 "$work/planted" || status=$?
if [ "$status" -ne 42 ]; then
  echo "self-test failed: planted secret not reported (exit $status)" >&2
  exit 1
fi
"$gitleaks" git --no-banner --redact --exit-code 42 "$work/clean"
echo "self-test passed: planted secret reported, clean repository passed"
