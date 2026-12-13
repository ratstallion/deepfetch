"""Build a self-contained Linux wheelhouse from the release wheel."""
import hashlib
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

wheel, = Path("dist").glob("deepfetch-*.whl")
version = wheel.name.split("-")[1]
name = f"deepfetch-{version}-linux-x86_64"
extras = "[aes,brotli,deflate64,lz4,lzfse,ntfs,ppmd,zstd]"
install = f"""#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")"
sha256sum --check --quiet SHA256SUMS
python -m pip install --no-index --find-links=. --only-binary=:all: "deepfetch{extras}=={version}"
python -m pip check
deepfetch doctor --strict
"""
readme = f"""Deepfetch {version} for Linux x86-64 with glibc 2.28 or newer.
Use CPython 3.11, 3.12 or 3.13 with venv, pip, Bash and sha256sum.
Run these commands in the extracted directory with your installed Python version.

python3.12 -m venv .venv
source .venv/bin/activate
bash install.sh

The installer checks the wheels and installs all runtime extras offline.
Python and system libraries are not bundled.
"""

with TemporaryDirectory() as tmp:
    folder = Path(tmp)
    for python in ("3.11", "3.12", "3.13"):
        subprocess.run([
            sys.executable, "-m", "pip", "download", "--dest", tmp,
            "--only-binary=:all:", "--implementation", "cp", "--python-version", python,
            "--platform", "manylinux_2_28_x86_64", "--platform", "manylinux_2_17_x86_64",
            "--platform", "manylinux2014_x86_64", f"{wheel.resolve()}{extras}",
        ], check=True)
    wheels = sorted(folder.glob("*.whl"))
    assert (folder / wheel.name).read_bytes() == wheel.read_bytes()
    hashes = "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in wheels)
    with ZipFile(f"{name}.zip", "x") as archive:
        for path in wheels:
            archive.write(path, f"{name}/{path.name}")
        archive.writestr(f"{name}/install.sh", install)
        archive.writestr(f"{name}/README.txt", readme)
        archive.writestr(f"{name}/SHA256SUMS", hashes)
