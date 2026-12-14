"""Timestamps of file metadata as exact ISO 8601 strings (ADR 0016).

Every record time is `YYYY-MM-DDTHH:MM:SS`, then a fraction with as many digits
as it needs (none when it is whole seconds), then `Z` when the format stores UTC,
a `+HH:MM` offset when it stores local time with its offset (exFAT), or nothing
when it stores local time of an unknown zone (FAT, the zip MS-DOS field). A FAT
access time is a date only. A time outside years 1 to 9999 is None.
"""

from datetime import datetime, timedelta
from decimal import ROUND_FLOOR, Decimal, InvalidOperation

_UNIX = datetime(1970, 1, 1)
_FILETIME = datetime(1601, 1, 1)


def _iso(base: datetime, seconds: int, frac: int, digits: int, zone: str) -> str | None:
    try:
        text = (base + timedelta(seconds=seconds)).isoformat()
    except OverflowError:
        return None
    if frac:
        text += "." + f"{frac:0{digits}d}".rstrip("0")
    return text + zone


def unix_time(seconds: int, nanoseconds: int = 0) -> str | None:
    """UTC seconds since 1970 plus nanoseconds. None for nanoseconds past 999,999,999."""
    if not 0 <= nanoseconds < 1_000_000_000:
        return None
    return _iso(_UNIX, seconds, nanoseconds, 9, "Z")


def filetime(ticks: int) -> str | None:
    """A Windows FILETIME: UTC 100-nanosecond ticks since 1601."""
    return _iso(_FILETIME, ticks // 10_000_000, ticks % 10_000_000, 7, "Z")


def decimal_time(text: str) -> str | None:
    """A PAX time: decimal UTC seconds since 1970, such as `1700000000.25`, kept to
    nanoseconds. None when the text is not a number or lies far outside years 1 to
    9999, which is checked before any conversion: `1e999999999` must not build a
    billion-digit integer."""
    try:
        d = Decimal(text)
        if not d.is_finite() or d.adjusted() > 12:
            return None
        seconds = int(d.to_integral_value(rounding=ROUND_FLOOR))
        return unix_time(seconds, int((d - seconds) * 1_000_000_000))
    except (InvalidOperation, ValueError, OverflowError):
        return None


def dos_time(date: int, time: int, centis: int = 0, zone: str = "") -> str | None:
    """An MS-DOS date and time, local, with 2-second resolution, plus `centis`
    hundredths of a second (FAT and exFAT keep 0 to 199). None when invalid."""
    year, month, day = 1980 + (date >> 9), date >> 5 & 15, date & 31
    hour, minute, second = time >> 11, time >> 5 & 63, (time & 31) * 2
    if hour > 23 or minute > 59 or second > 59 or centis > 199:
        return None
    try:
        base = datetime(year, month, day, hour, minute, second)
    except ValueError:
        return None
    return _iso(base, centis // 100, centis % 100, 2, zone)


def dos_date(date: int) -> str | None:
    """An MS-DOS date alone, `YYYY-MM-DD`, or None when invalid."""
    try:
        return datetime(1980 + (date >> 9), date >> 5 & 15, date & 31).date().isoformat()
    except ValueError:
        return None


def utc_offset(code: int) -> str:
    """An exFAT UTC offset byte as `+HH:MM`, or "" when its valid bit is clear."""
    if not code & 0x80:
        return ""
    quarters = code & 0x7F
    minutes = 15 * (quarters - 0x80 if quarters & 0x40 else quarters)
    sign = "-" if minutes < 0 else "+"
    return f"{sign}{abs(minutes) // 60:02d}:{abs(minutes) % 60:02d}"


_HFS = datetime(1904, 1, 1)


def hfs_time(seconds: int) -> str | None:
    """An HFS+ catalog date: UTC seconds since 1904. None for 0, which HFS+ uses
    for a date never set."""
    return _iso(_HFS, seconds, 0, 0, "Z") if seconds else None


def epoch_ns(text: str | None) -> int | None:
    """Nanoseconds since 1970 UTC for a record time, to set a file's time on disk.
    A time with no zone is read as UTC, and a date alone as its midnight. None for
    None or text that is not a record time."""
    if not text:
        return None
    body, zone = text, timedelta(0)
    if body.endswith("Z"):
        body = body[:-1]
    elif len(body) > 6 and body[-6] in "+-" and body[-3] == ":":
        try:
            sign = 1 if body[-6] == "+" else -1
            zone = sign * timedelta(hours=int(body[-5:-3]), minutes=int(body[-2:]))
        except ValueError:
            return None
        body = body[:-6]
    whole, _, frac = body.partition(".")
    if not frac.isdigit() and frac:
        return None
    try:
        seconds = (datetime.fromisoformat(whole) - zone - _UNIX) // timedelta(seconds=1)
    except (ValueError, OverflowError):
        return None
    return seconds * 1_000_000_000 + int((frac + "000000000")[:9] or 0)
