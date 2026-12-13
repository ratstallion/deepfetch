#!/usr/bin/env bash
set -euo pipefail
image=$1
docker run --rm --network none "$image" doctor --strict
work=$(mktemp -d)
cd "$work"
printf 'deepfetch test\n' > expected
python3 -m zipfile -c input.zip expected
run=(docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD:/data" "$image" --local /data)
"${run[@]}" ls s3://./input.zip > listing
pointer=$(cut -f4 listing)
"${run[@]}" fetch "$pointer" -o /data/result
cmp expected result
