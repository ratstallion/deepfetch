from deepfetch.cli import main
from deepfetch.codecs import decode, native


def test_doctor_reports_missing_codecs_and_fallbacks(monkeypatch, capsys):
    def unavailable():
        raise ImportError("decoder not installed")

    monkeypatch.setattr(decode, "extra_probes", lambda: {"deflate64": unavailable, "aes": lambda: True})
    monkeypatch.setattr(native, "fwnt", lambda: None)
    monkeypatch.setattr(native, "has_lzfse", lambda: True)
    assert main(["doctor"]) == 0
    report = capsys.readouterr()
    assert "aes: available" in report.out
    assert "deflate64: unavailable" in report.out
    assert "decoder not installed" in report.err
    assert "ntfs: Python fallback" in report.out
    assert main(["doctor", "--strict"]) == 1
