#!/usr/bin/env bash
# Capture demo/transcript.txt from real CLI runs. Run from the repo root
# after `npm run build`. The GIF is rendered from this transcript by
# scripts/render-gif.py, so what the demo shows is what the tool printed.
set -u
cd "$(dirname "$0")/.."
out="demo/transcript.txt"

{
  echo '$ atsecure replay'
  node dist/cli.js replay
  echo
  echo '$ atsecure check --root examples/env-keep'
  node dist/cli.js check --root examples/env-keep
  echo "exit code: $?"
} > "$out"
echo "wrote $out"
