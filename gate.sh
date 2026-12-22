#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
export PATH="$HOME/.blood/bin:$PATH"

if git grep --untracked -nE '(^|[^:"/])//([^/]|$)' -- '*.blood'; then
  echo "gate: comments are forbidden" >&2
  exit 1
fi

if git grep --untracked -nwE 'needs|unsafe|extern' -- 'pkg/passkey/*.blood' ':!pkg/passkey/*_tests.blood'; then
  echo "gate: pkg/passkey must stay pure" >&2
  exit 1
fi

blood test
blood check
blood lint > /tmp/blood-passkey-lint.$$ || { cat /tmp/blood-passkey-lint.$$; exit 1; }
if grep -E 'pkg/passkey/|passkey\.' /tmp/blood-passkey-lint.$$; then
  echo "gate: lint findings in this repository" >&2
  exit 1
fi
rm -f /tmp/blood-passkey-lint.$$
(cd tools/compare && bun install --frozen-lockfile --silent)
for seed in 1 2 3 4; do bun tools/compare/compare.ts 300 "$seed"; done
echo "gate ok ($(blood --version))"
