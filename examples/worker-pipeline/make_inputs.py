"""Build the test inputs and the SHA-256 every file should arrive with.

    python examples/worker-pipeline/make_inputs.py [extra files or dirs ...]

Writes examples/worker-pipeline/inputs/ and inputs/expected.json, which maps
"source_key|path" to the file's SHA-256. Extra arguments (such as a real
E01's segments) are copied in as they are; their files are checked with The
Sleuth Kit by check.py instead.
"""

import gzip
import hashlib
import io
import json
import lzma
import random
import shutil
import sys
import tarfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
FIX = REPO / "tests" / "fixtures"
OUT = HERE / "inputs"
expected: dict[str, str] = {}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def files(seed: int, n: int) -> dict[str, bytes]:
    rng = random.Random(seed)
    out = {}
    for i in range(n):
        kind = i % 3
        size = rng.choice([0, 1, 100, 5000, 70_000, 1_300_000])
        if kind == 0:
            data = (f"line {i}\n" * (size // 7 + 1)).encode()[:size]
        elif kind == 1:
            data = rng.randbytes(size)
        else:
            data = b"MZ" + bytes(size)
        out[f"dir{i % 4}/sub{i % 2}/file{i:03d}.bin"] = data
    return out


def zip_bytes(members: dict[str, bytes], method=zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", method) as z:
        for name, data in members.items():
            z.writestr(name, data)
    return buf.getvalue()


def tar_bytes(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as t:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def put(key: str, data: bytes, members: dict[str, bytes], prefix: str = "") -> None:
    (OUT / key).write_bytes(data)
    for name, body in members.items():
        expected[f"{key}|{prefix}{name}"] = sha(body)


def main() -> None:
    shutil.rmtree(OUT, ignore_errors=True)
    OUT.mkdir()

    a = files(1, 60)
    put("plain-deflate.zip", zip_bytes(a), a)
    put("plain-stored.zip", zip_bytes(a, zipfile.ZIP_STORED), a)
    put("plain.tar", tar_bytes(a), a)
    put("plain.tar.gz", gzip.compress(tar_bytes(a), mtime=0), a)
    one = a["dir1/sub1/file001.bin"]
    put("single.bin.gz", gzip.compress(one, mtime=0), {"media": one})  # no name in the header: tasks call it "media"

    # Nesting: a zip inside a tar.gz, a tar inside a zip, a zip inside a zip inside a zip.
    b, c = files(2, 20), files(3, 20)
    put("nested.tar.gz", gzip.compress(tar_bytes({"inner/b.zip": zip_bytes(b), "top.txt": b"top\n"}), mtime=0),
        {"top.txt": b"top\n"})
    for name, body in b.items():
        expected[f"nested.tar.gz|inner/b.zip/{name}"] = sha(body)
    put("zip-of-tar.zip", zip_bytes({"c.tar": tar_bytes(c)}), {})
    for name, body in c.items():
        expected[f"zip-of-tar.zip|c.tar/{name}"] = sha(body)
    deep = {"leaf.txt": b"three levels down\n"}
    put("deep.zip", zip_bytes({"l1.zip": zip_bytes({"l2.zip": zip_bytes(deep)})}), {})
    expected["deep.zip|l1.zip/l2.zip/leaf.txt"] = sha(deep["leaf.txt"])

    # Compression methods made by 7-Zip. Their names and contents come from zipfile.
    for name in ("7z-bzip2.zip", "7z-deflate64.zip", "7z-lzma.zip"):
        data = (FIX / name).read_bytes()
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            members = {i.filename: b"" for i in z.infolist() if not i.is_dir()}
            if name != "7z-deflate64.zip":  # zipfile cannot inflate Deflate64
                members = {n: z.read(n) for n in members}
        put(name, data, members if name != "7z-deflate64.zip" else {})

    # Disk Images: two partition-table E01s whose partitions hold no Filesystem, so
    # each partition arrives as one file, and an E01 holding the NTFS fixture.
    for disk, table in (("mbr", "mbr.sfdisk.json"), ("gpt", "gpt.sfdisk.json")):
        raw = lzma.decompress((FIX / "images" / f"{disk}.raw.xz").read_bytes())
        for seg in sorted((FIX / "images").glob(f"{disk}.E*.xz")):
            (OUT / seg.name[:-3]).write_bytes(lzma.decompress(seg.read_bytes()))
        parts = json.loads((FIX / "images" / table).read_text(encoding="utf-8"))["partitiontable"]["partitions"]
        for i, p in enumerate(parts, 1):
            if p["type"] in ("5", "f"):
                continue
            index = int(p["node"].rsplit("raw", 1)[1]) if disk == "mbr" else i
            expected[f"{disk}.E01|partition{index}"] = sha(raw[p["start"] * 512 : (p["start"] + p["size"]) * 512])

    # 0.8 formats from the repo's fixtures, each with the hashes its make script recorded.
    seven = json.loads((FIX / "sevenzip" / "expected.json").read_text(encoding="utf-8"))
    for name in ("lzma2-solid.7z", "lzma2-nonsolid.7z", "multi.7z", "nested.7z", "filter-BCJ.7z", "bzip2.7z",
                 "delta-lzma2.7z", "deflate.7z", "copy.7z", "empties.7z"):
        shutil.copyfile(FIX / "sevenzip" / name, OUT / name)
        for m in seven[name]["members"]:
            if "sha256" in m and not m["Attributes"].startswith("D"):
                expected[f"{name}|{m['Path']}"] = m["sha256"]
    for image in json.loads((FIX / "fat" / "fat.json").read_text(encoding="utf-8"))["images"]:
        (OUT / image["image"]).write_bytes(lzma.decompress((FIX / "fat" / f"{image['image']}.xz").read_bytes()))
        for e in image["entries"]:
            if e["kind"] == "file":
                expected[f"{image['image']}|{e['path']}"] = e["sha256"]
    for name, entries in json.loads(gzip.decompress((FIX / "ext" / "ext.json.gz").read_bytes())).items():
        (OUT / name).write_bytes(lzma.decompress((FIX / "ext" / f"{name}.xz").read_bytes()))
        for e in entries:
            if e["kind"] == "file" and "sha256" in e:
                expected[f"{name}|{e['path']}"] = e["sha256"]  # a 16-digit prefix: check.py compares prefixes
    (OUT / "wof.img").write_bytes(gzip.decompress((FIX / "wof" / "wof.img.gz").read_bytes()))
    for e in json.loads((FIX / "wof" / "wof.json").read_text(encoding="utf-8"))["entries"]:
        expected[f"wof.img|{e['path']}"] = e["sha256"]

    for extra in sys.argv[1:]:
        for f in ([Path(extra)] if Path(extra).is_file() else sorted(Path(extra).iterdir())):
            print("copying", f.name)
            shutil.copyfile(f, OUT / f.name)
            if f.name == "disk.E01":  # the trial E01 that holds the NTFS fixture
                for e in json.loads((FIX / "ntfs" / "ntfs.json").read_text(encoding="utf-8"))["entries"]:
                    if e["kind"] == "file" and "sha256" in e:
                        expected[f"disk.E01|partition1/{e['path']}"] = e["sha256"]

    (OUT / "expected.json").write_text(json.dumps(expected, indent=0, sort_keys=True))
    print(f"{len(list(OUT.iterdir())) - 1} objects, {len(expected)} expected files")


if __name__ == "__main__":
    main()
