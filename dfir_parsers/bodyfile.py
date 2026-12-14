"""The Sleuth Kit body file v3: one input line with four independent times."""
from __future__ import annotations

import codecs
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation, ROUND_FLOOR
from io import TextIOWrapper

import pyarrow as pa

from .common import FileParser, UTC_TIME


EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
TIME_NAMES = ("atime", "mtime", "ctime", "crtime")

BODY_SCHEMA = pa.schema([
    ("ts", UTC_TIME),
    ("ts_description", pa.string()),
    ("name", pa.string()),
    ("inode", pa.string()),
    ("mode", pa.string()),
    ("uid", pa.int64()),
    ("gid", pa.int64()),
    ("size", pa.int64()),
    ("md5", pa.string()),
    ("source_file", pa.string()),
    ("line_number", pa.uint64()),
])

def _unix_time(text):
    if text in ("", "-", "0"):
        return None
    seconds = Decimal(text)
    if not seconds.is_finite():
        raise ValueError(f"invalid Unix timestamp {text!r}")
    if seconds.is_zero():
        return None
    micros = (seconds * 1_000_000).to_integral_value(rounding=ROUND_FLOOR)
    return EPOCH + timedelta(microseconds=int(micros))


@contextmanager
def _open_text(path):
    with path.open("rb") as raw:
        has_utf16_bom = raw.peek(2).startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
        encoding = "utf-16" if has_utf16_bom else "utf-8-sig"
        with TextIOWrapper(raw, encoding=encoding, errors="backslashreplace") as text:
            yield text


class BodyfileParser(FileParser):
    group = "bodyfile"
    schema = BODY_SCHEMA
    patterns = ("bodyfile", "bodyfile.txt", "*.body", "*.bodyfile", "*.body.txt", "*.bodyfile.txt")

    def records(self, path):
        source = self.source_name(path)
        with _open_text(path) as stream:
            for number, line in enumerate(stream, 1):
                if not line.strip() or line.startswith("#"):
                    continue
                try:
                    digest, rest = line.rstrip("\r\n").split("|", 1)
                    name, inode, mode, uid, gid, size, *times = rest.rsplit("|", 9)
                    if len(times) != 4:
                        raise ValueError("expected 11 TSK bodyfile fields")
                    row = {"name": name, "md5": digest, "inode": inode, "mode": mode,
                           "source_file": source, "line_number": number}
                    for key, value in (("uid", uid), ("gid", gid), ("size", size)):
                        row[key] = None if value in ("", "-") else int(value)
                    timestamps = [_unix_time(value) for value in times]
                except (ValueError, InvalidOperation, OverflowError) as error:
                    raise ValueError(f"{source}:{number}: {error}") from error

                for label, ts in zip(TIME_NAMES, timestamps, strict=True):
                    ts = ts if ts is not None else EPOCH
                    yield {"ts": ts, "ts_description": label, **row}

