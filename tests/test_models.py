import msgspec
import pytest

from deepfetch import models
from deepfetch.errors import InvalidPointer, UnsupportedFormat, UnsupportedPointerVersion
from deepfetch.models import (
    EwfLayer,
    ManifestHeader,
    MemberPointer,
    NtfsLayer,
    NtfsRecord,
    PartitionLayer,
    SourceObject,
    ZipLayer,
    ZipRecord,
    decode_header,
    decode_record,
    canonical,
    pointer_for,
)

SOURCE = SourceObject(bucket="b", key="a.zip", etag="9b2c")
LAYER = ZipLayer(name="logs/app.log", lho=0, csize=1024, usize=4096, method=8, crc32=305419896, hint=46, name_crc=1)
POINTER = MemberPointer.of((SOURCE,), (LAYER,))

# Pinned per pointer version and key version. Changing either breaks stored values.
PINNED_STRING = (
    "dfp1.eyJsYXllcnMiOlt7ImNyYzMyIjozMDU0MTk4OTYsImNzaXplIjoxMDI0LCJmb3JtYXQiOiJ6aXAiLCJoaW50Ijo0NiwibGhvIjow"
    "LCJtZXRob2QiOjgsIm5hbWUiOiJsb2dzL2FwcC5sb2ciLCJuYW1lX2NyYyI6MSwidXNpemUiOjQwOTZ9XSwic291cmNlIjpbeyJidWNr"
    "ZXQiOiJiIiwiZXRhZyI6IjliMmMiLCJrZXkiOiJhLnppcCJ9XSwidiI6MX0"
)
PINNED_KEY = "dfk1._1KSixn9-u8R_J3-YQqwHg"


def test_pinned_string_and_key():
    assert str(POINTER) == PINNED_STRING
    assert POINTER.key() == PINNED_KEY
    assert MemberPointer.decode(PINNED_STRING) == POINTER


def test_json_form_decodes_too():
    assert MemberPointer.decode(POINTER.to_json()) == POINTER


def test_key_ignores_decode_fields_and_version_id():
    other = MemberPointer.of(
        (SourceObject(bucket="b", key="a.zip", etag="9b2c", version_id="v7", size=99),),
        (ZipLayer(name="renamed", lho=0, csize=1, usize=2, method=0, crc32=3, hint=4, name_crc=5, encrypted=True),),
    )
    assert other.key() == POINTER.key()
    assert str(other) != str(POINTER)


def test_key_changes_with_offset_and_etag():
    moved = MemberPointer.of((SOURCE,), (ZipLayer(**{**_fields(LAYER), "lho": 10}),))
    replaced = MemberPointer.of((SourceObject(bucket="b", key="a.zip", etag="ffff"),), (LAYER,))
    assert len({POINTER.key(), moved.key(), replaced.key()}) == 3


def test_pointers_are_hashable():
    assert len({POINTER, MemberPointer.decode(str(POINTER))}) == 1


@pytest.mark.parametrize(
    "raw, error",
    [
        ("nope", InvalidPointer),
        ("dfp1.!!!", InvalidPointer),
        (b'{"v":3,"source":[],"layers":[]}', UnsupportedPointerVersion),
        (POINTER.to_json().replace(b'"zip"', b'"rar"'), UnsupportedFormat),
        (POINTER.to_json().replace(b'"v":1', b'"v":1,"extra":1'), InvalidPointer),
    ],
)
def test_bad_pointers(raw, error):
    with pytest.raises(error):
        MemberPointer.decode(raw)


def test_record_round_trip_and_pointer():
    header = ManifestHeader(format_version=1, container_type="zip", source=(SOURCE,), generator="t", member_count=1)
    record = ZipRecord(kind="file", **_fields(LAYER), mtime="2026-01-02T03:04:06")
    assert decode_header(canonical(header)) == header
    assert decode_record(canonical(record)) == record
    assert pointer_for(header, record) == POINTER


def _fields(layer: ZipLayer) -> dict:
    return {f: getattr(layer, f) for f in layer.__struct_fields__}


# An Image pointer down to an NTFS file, pinned from deepfetch 0.7 before NtfsLayer had
# `stream`. An empty `stream` must leave the string and the key byte-identical (ADR 0011).
NTFS_SOURCE = SourceObject(bucket="b", key="disk.E01", etag="9b2c")
NTFS_PREFIX = (EwfLayer(size=1 << 30, chunk=32768), PartitionLayer(index=2, start=1 << 20, size=1 << 29, ecrc=7))
NTFS_PINNED_STRING = (
    "dfp1.eyJsYXllcnMiOlt7ImNodW5rIjozMjc2OCwiZm9ybWF0IjoiZXdmIiwic2l6ZSI6MTA3Mzc0MTgyNH0seyJlY3JjIjo3LCJmb3JtYXQi"
    "OiJwYXJ0IiwiaW5kZXgiOjIsInNpemUiOjUzNjg3MDkxMiwic3RhcnQiOjEwNDg1NzZ9LHsiZm9ybWF0IjoibnRmcyIsIm5hbWUiOiJhLnR4"
    "dCIsInJlY29yZCI6NDEsInNlcSI6Mywic2l6ZSI6OTN9XSwic291cmNlIjpbeyJidWNrZXQiOiJiIiwiZXRhZyI6IjliMmMiLCJrZXkiOiJk"
    "aXNrLkUwMSJ9XSwidiI6MX0"
)
NTFS_PINNED_KEY = "dfk1.MX6Oob4enPDtXuKWizZE-Q"


def test_ntfs_stream_field_is_left_out_when_empty():
    plain = MemberPointer.of((NTFS_SOURCE,), (*NTFS_PREFIX, NtfsLayer(record=41, seq=3, name="a.txt", size=93)))
    assert str(plain) == NTFS_PINNED_STRING and plain.key() == NTFS_PINNED_KEY
    assert MemberPointer.decode(NTFS_PINNED_STRING) == plain
    ads = NtfsLayer(record=41, seq=3, name="a.txt", size=93, stream="Zone.Identifier")
    named = MemberPointer.of((NTFS_SOURCE,), (*NTFS_PREFIX, ads))
    assert b'"stream":"Zone.Identifier"' in named.to_json()
    assert ads.address() == {"format": "ntfs", "record": 41, "seq": 3, "stream": "Zone.Identifier"}
    assert named.key() != NTFS_PINNED_KEY and MemberPointer.decode(str(named)) == named
    record = NtfsRecord(kind="file", record=41, seq=3, name="a.txt", size=93, path="a.txt")
    assert b"stream" not in canonical(record) and record.layer() == plain.layers[-1]


def test_every_error_pickles_with_its_message_and_attributes():
    import pickle

    from deepfetch import errors

    cases = [errors.ObjectChanged("b", "k", "e1", "e2"), errors.UnsupportedPointerVersion(9, 1),
             errors.DiscardLimitExceeded(10, 5), errors.UnsupportedFormat("x"),
             errors.UnsupportedCompressionMethod(98, "PPMd", extra=None),
             errors.EncryptedMember("m", password_helps=False, extra="aes"), errors.WrongPassword("w")]
    for e in cases:
        back = pickle.loads(pickle.dumps(e))
        assert type(back) is type(e) and str(back) == str(e) and vars(back) == vars(e)


@pytest.mark.parametrize("field, value", [("lho", -5), ("csize", -1), ("usize", 1 << 63)])
def test_a_pointer_number_out_of_range_is_invalid(field, value):
    pointer = models.MemberPointer.of(
        (models.SourceObject(bucket="b", key="a.zip", etag="e"),),
        (models.ZipLayer(name="a", lho=0, hint=30, csize=1, usize=1, method=0, crc32=0, name_crc=0),))
    raw = msgspec.json.decode(pointer.to_json())
    raw["layers"][0][field] = value
    with pytest.raises(InvalidPointer, match=field):
        models.MemberPointer.decode(msgspec.json.encode(raw))


def test_a_pointer_with_an_empty_key_is_invalid():
    raw = {"v": 1, "source": [{"bucket": "b", "key": "", "etag": "e"}], "layers": []}
    with pytest.raises(InvalidPointer, match="bucket and a key"):
        models.MemberPointer.decode(msgspec.json.encode(raw))
