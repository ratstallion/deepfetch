#!/usr/bin/env bash
set -euo pipefail
python .github/wheelhouse.py
unzip -q deepfetch-*-linux-x86_64.zip
bundle=$(realpath deepfetch-*-linux-x86_64)
for image in python:3.11-slim registry.access.redhat.com/ubi9/python-312:latest python:3.13-slim; do
  docker run --rm --network none -v "$bundle:/w:ro" --entrypoint bash "$image" -ec '
    python3 -m venv /tmp/env
    source /tmp/env/bin/activate
    bash /w/install.sh'
done
