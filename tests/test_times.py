from deepfetch.times import decimal_time, dos_date, dos_time, filetime, unix_time, utc_offset


def test_utc_times_keep_their_precision_and_trim_zeros():
    assert unix_time(0) == "1970-01-01T00:00:00Z"
    assert unix_time(-1, 500_000_000) == "1969-12-31T23:59:59.5Z"
    assert unix_time(1_700_000_000, 123_456_789) == "2023-11-14T22:13:20.123456789Z"
    assert filetime(0) == "1601-01-01T00:00:00Z"
    assert filetime(133_000_000_001_234_567) == "2022-06-18T04:26:40.1234567Z"
    assert unix_time(1 << 40) is None and filetime(1 << 63) is None  # past year 9999


def test_pax_decimal_times():
    assert decimal_time("1700000000.25") == "2023-11-14T22:13:20.25Z"
    assert decimal_time("-1.5") == "1969-12-31T23:59:58.5Z"
    assert decimal_time("1.0000000001") == "1970-01-01T00:00:01Z"  # past nanoseconds is cut
    assert decimal_time("inf") is None and decimal_time("x") is None and decimal_time("1e30") is None


def test_dos_times_are_local_with_an_optional_offset():
    date, time = (44 << 9) | (5 << 5) | 17, (13 << 11) | (45 << 5) | 15
    assert dos_time(date, time) == "2024-05-17T13:45:30"
    assert dos_time(date, time, 199) == "2024-05-17T13:45:31.99"
    assert dos_time(date, time, 0, "+10:30") == "2024-05-17T13:45:30+10:30"
    assert dos_time(0, 0) is None                                # month 0
    assert dos_time((41 << 9) | (2 << 5) | 29, 0) is None        # 2021-02-29
    assert dos_time((44 << 9) | (1 << 5) | 1, 24 << 11) is None  # hour 24
    assert dos_date(date) == "2024-05-17" and dos_date(0) is None


def test_exfat_offsets():
    assert utc_offset(0x80 | 40) == "+10:00"
    assert utc_offset(0x80 | (0x80 - 14)) == "-03:30"
    assert utc_offset(40) == ""  # valid bit clear


def test_huge_or_odd_values_are_none_and_fast():
    assert decimal_time("1e999999999") is None and decimal_time("-1e20") is None
    assert unix_time(0, 1_000_000_000) is None and unix_time(0, -1) is None
