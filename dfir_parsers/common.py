"""Shared file discovery and bounded, incremental Parquet writing."""
from __future__ import annotations

import hashlib
import json
import os
import sys
from fnmatch import fnmatchcase
from itertools import chain
from pathlib import Path
from tempfile import TemporaryDirectory

import pyarrow as pa
import pyarrow.parquet as pq
from typing import Iterable

UTC_TIME = pa.timestamp("us", tz="UTC")
BATCH_ROWS = 4096
BATCH_BYTES = 4 * 1024 * 1024


def utf8(value):
    text = str(value)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return text.encode("utf-8", "backslashreplace").decode("utf-8")
    return text


def json_text(value, default=None):
    options = {"separators": (",", ":"), "default": default, "allow_nan": False}
    text = json.dumps(value, ensure_ascii=False, **options)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return json.dumps(value, ensure_ascii=True, **options)
    return text


def fingerprint(text):
    return hashlib.blake2b(text.encode("utf-8", "surrogatepass"), digest_size=12).hexdigest()


def _raise_os_error(error):
    raise error


class Parser:
    """Construct in the parent process. Discover/open inputs only in parse()."""

    patterns = ()

    def __init__(self, target_root, output_dir):
        self.target_root = Path(target_root)
        self.output_dir = Path(output_dir)

    @classmethod
    def matches_name(cls, name):
        return any(fnmatchcase(name.casefold(), pattern) for pattern in cls.patterns)

    def parse(self):
        raise NotImplementedError()

    def sources(self):
        root = self.target_root
        if root.is_file():
            yield root
            return
        if not root.is_dir():
            raise FileNotFoundError(root)
        out = self.output_dir.resolve()
        for base, dirs, names in os.walk(root, onerror=_raise_os_error):
            current = Path(base)
            dirs[:] = sorted(d for d in dirs if (current / d).resolve() != out)
            for name in sorted(names):
                if self.matches_name(name):
                    path = current / name
                    if path.is_file():
                        yield path

    def source_name(self, path):
        if path == self.target_root:
            return utf8(path.name)
        return utf8(path.relative_to(self.target_root).as_posix())


class FileParser(Parser):
    """One table per artifact type. Keep provenance in each row's source_file."""
    group: str | None = None
    schema = None

    def parse(self):
        sources = list(self.sources())
        path = self.output_dir / f"{self.group}.parquet"
        rows = iter(self.records_from_sources(sources))
        try:
            first = next(rows)
        except StopIteration:
            return []
        write_file(path, self.schema, chain((first,), rows))
        return [path]

    def records(self, source) -> Iterable:
        raise NotImplementedError()

    def records_from_sources(self, sources):
        for source in sources:
            try:
                yield from self.records(source)
            except Exception as error:
                error.add_note(f"Input: {source}")
                raise


def row_size(value):
    size = sys.getsizeof(value)
    if isinstance(value, dict):
        return size + sum(row_size(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return size + sum(row_size(v) for v in value)
    return size


class BatchWriter:
    """Write to a staging path. The caller publishes it after close()."""

    def __init__(self, path, schema):
        self.schema = schema
        self.rows = []
        self.bytes = 0
        indexed = [k for k in schema.names if k not in {"EventData", "UserData", "SystemExtra", "EventExtra"}]
        self.writer = pq.ParquetWriter(path, schema, compression="zstd",
                                       use_dictionary=indexed, write_statistics=indexed)

    def add(self, row):
        self.rows.append(row)
        self.bytes += row_size(row)
        if len(self.rows) >= BATCH_ROWS or self.bytes >= BATCH_BYTES:
            self.flush()

    def flush(self):
        if self.rows:
            self.write_batch(self.rows)
            self.rows.clear()
            self.bytes = 0

    def write_batch(self, rows):
        self.writer.write_batch(pa.RecordBatch.from_pylist(rows, schema=self.schema))

    def close(self):
        try:
            self.flush()
        finally:
            self.writer.close()

    def abort(self):
        self.rows.clear()
        self.writer.close()


def write_file(path, schema, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=path.parent, prefix=".writing-") as temp:
        stage = Path(temp) / path.name
        writer = BatchWriter(stage, schema)
        try:
            for row in rows:
                if row:
                    writer.add(row)
        except BaseException:
            writer.abort()
            raise
        writer.close()
        stage.replace(path)
