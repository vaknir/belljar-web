#!/bin/sh
set -eu
enabled=$(gh api repos/vaknir/belljar-web/immutable-releases --jq .enabled)
if [ "$enabled" != true ]; then
  echo "Immutable releases are not enabled. Stop publication." >&2
  exit 1
fi
echo "Immutable releases verified for vaknir/belljar-web."
