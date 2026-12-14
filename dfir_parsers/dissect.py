"""Adapt a Dissect function or a flow.record iterator to typed Parquet parts."""
from __future__ import annotations

import errno
import os
from collections import Counter, OrderedDict, defaultdict
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from tempfile import TemporaryDirectory

import pyarrow as pa
import pyarrow.parquet as pq
from flow.record import Record, RecordDescriptor, iter_timestamped_records
from flow.record.jsonpacker import JsonRecordPacker

from . import common
from .common import BatchWriter, Parser, UTC_TIME, fingerprint, json_text, utf8


MAX_OPEN_PARTS = 4
OWNER = b"dfir_dissect_owner"
ARTIFACT_TABLES = {"bodyfile", "evtx", "mft", "usn"}


def keep(name):
    return not name.startswith("_") and name not in {"domain", "hostname"}


def _json_default(value):
    encoded = JsonRecordPacker(pack_descriptors=False).pack_obj(value)
    if isinstance(value, Record):
        return {name: item for name, item in encoded.items() if keep(name)}
    return encoded


def encoded_field(kind):
    if kind.endswith("[]") or kind == "stringlist":
        inner = "string" if kind == "stringlist" else kind[:-2]
        dtype, convert = encoded_field(inner)
        return pa.list_(dtype), lambda items: [convert(v) if v is not None else None for v in items]
    if kind in {"record", "dynamic", "dictlist", "digest", "command"}:
        return pa.string(), lambda v: json_text(v, default=_json_default)
    if kind in {"net.tcp.Port", "net.udp.Port", "uint16"}:
        return pa.uint16(), int
    if kind in {"uint32", "unix_file_mode"}:
        return pa.uint32(), int
    if kind in {"varint", "filesize"}:
        return pa.decimal128(38, 0), int
    if kind == "datetime":
        return UTC_TIME, lambda v: v
    if kind == "boolean":
        return pa.bool_(), bool
    if kind == "float":
        return pa.float64(), float
    if kind == "bytes":
        return pa.binary(), bytes
    return pa.string(), utf8


@dataclass
class Layout:
    group: str
    signature: str
    schema: pa.Schema
    conversions: list


@lru_cache(maxsize=128)
def _layout(descriptor):
    fields = []
    conversions = []
    projected = [(field.typename, name) for name, field in descriptor.fields.items() if keep(name)]
    for kind, name in projected:
        dtype, convert = encoded_field(kind)
        fields.append(pa.field(name, dtype, metadata={"dissect_type": kind}))
        conversions.append((name, convert))
    if not fields:
        # Parquet cannot represent a nonempty row group with zero leaf columns.
        fields.append(pa.field("record_present", pa.bool_()))
    schema = pa.schema(fields, metadata={"descriptor": descriptor.name})
    signature = fingerprint(json_text(projected))
    return Layout(descriptor.name.replace("/", "."), signature, schema, conversions)


class DissectParser(Parser):
    function = None
    multi_timestamp = False

    def __init__(self, target_root, output_dir):
        super().__init__(target_root, output_dir)

    def parse(self):
        from dissect.target import Target

        target = Target.open(self.target_root)
        plugin, method = target.get_function(self.function)
        declaration = method.fget if isinstance(method, property) else method
        descriptors = getattr(declaration, "__record__", None)
        if descriptors is None:  # Whole namespace plugins expose their combined declaration on __call__.
            descriptors = getattr(getattr(declaration, "__call__", None), "__record__", None)
        if descriptors is None:
            prop = getattr(type(plugin), self.function.rsplit(".", 1)[-1], None)
            if isinstance(prop, property):
                descriptors = getattr(prop.fget, "__record__", None)
        function = method.__get__(plugin) if isinstance(method, property) else method
        return self.write_records(function() if callable(function) else function, descriptors=descriptors)

    def write_records(self, records, *, descriptors=None):
        """Supply the producer's declared descriptor(s) for flat output; unknown streams are dynamic."""
        key = fingerprint(json_text([str(self.target_root.resolve()), self.function]))
        if isinstance(records, Record):
            records = (records,)
        prefix = f"dissect-{key}-"
        declared = _static_descriptors(descriptors)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=self.output_dir, prefix=".dissect-") as temp:
            stage = Path(temp)
            dynamic = set()
            parts = self._stage(records, stage, prefix, key, declared, dynamic)
            old = set(self.output_dir.glob(f"*/{prefix}*.parquet"))
            old.update(p for p in self.output_dir.glob("*.parquet")
                       if p.stem not in ARTIFACT_TABLES and _owner(p) == key.encode())
            result = []
            for group, relatives in parts.items():
                if group in dynamic:
                    for relative in relatives:
                        path = self.output_dir / relative
                        path.parent.mkdir(exist_ok=True)
                        (stage / relative).replace(path)
                        result.append(path)
                else:
                    staged = _single_part(stage, group, relatives)
                    result.append(_publish_static(staged, self.output_dir, group, key))
            for path in old.difference(result):
                path.unlink(missing_ok=True)
            for directory in {p.parent for p in old if p.parent != self.output_dir}:
                try:
                    directory.rmdir()
                except OSError as error:
                    if error.errno not in (errno.ENOENT, errno.ENOTEMPTY, errno.EEXIST):
                        raise
        return result

    def _batches(self, records, declared, dynamic):
        # Group one bounded window before writing. Alternating schemas must not create one file per row.
        groups = {}
        count = size = 0
        for original in records:
            if not isinstance(original, Record):
                raise TypeError(f"{self.function!r} returned {type(original).__name__}, expected a Dissect Record")
            desc = original._desc
            if declared.get(desc.name) != desc:
                dynamic.add(desc.name.replace("/", "."))
            items = iter_timestamped_records(original) if self.multi_timestamp else (original,)
            for record in items:
                layout = _layout(record._desc)
                key = (layout.group, layout.signature)
                row = {}
                for name, convert in layout.conversions:
                    value = getattr(record, name)
                    row[name] = None if value is None else convert(value)
                if key not in groups:
                    groups[key] = (layout, [])
                groups[key][1].append(row or {"record_present": True})
                count += 1
                size += common.row_size(row)
                if count >= common.BATCH_ROWS or size >= common.BATCH_BYTES:
                    yield from groups.values()
                    groups.clear()
                    count = size = 0
        yield from groups.values()

    def _stage(self, records, stage, prefix, owner, declared, dynamic):
        active = OrderedDict()
        numbers = Counter()
        paths = defaultdict(list)
        signatures = {}
        try:
            for layout, rows in self._batches(records, declared, dynamic):
                key = (layout.group, layout.signature)
                if signatures.setdefault(layout.group, layout.signature) != layout.signature:
                    dynamic.add(layout.group)
                if key not in active:
                    if len(active) >= MAX_OPEN_PARTS:
                        active.popitem(last=False)[1].close()
                    numbers[key] += 1
                    part = Path(layout.group) / f"{prefix}{layout.signature}-{numbers[key]:04}.parquet"
                    (stage / layout.group).mkdir(exist_ok=True)
                    schema = layout.schema.with_metadata({**layout.schema.metadata, OWNER: owner.encode()})
                    active[key] = BatchWriter(stage / part, schema)
                    paths[layout.group].append(part)
                active.move_to_end(key)
                active[key].write_batch(rows)
                rows.clear()
            while active:
                active.popitem(last=False)[1].close()
        finally:
            for writer in active.values():
                writer.abort()
        return paths


def _static_descriptors(descriptors):
    items = (descriptors,) if isinstance(descriptors, RecordDescriptor) else descriptors or ()
    fixed = {}
    for desc in items:
        if not isinstance(desc, RecordDescriptor):
            continue
        fields = desc.get_field_tuples()
        # DynamicDescriptor(types) is an ordinary RecordDescriptor built from (type, type) pairs.
        marker = desc.name == "_".join(t for t, _ in fields) and all(t == n for t, n in fields)
        if marker or (desc.name in fixed and fixed[desc.name] != desc):
            fixed[desc.name] = None
        else:
            fixed[desc.name] = desc
    return fixed


def _single_part(stage, group, parts):
    if len(parts) == 1:
        return stage / parts[0]
    # An LRU eviction during streaming can have split even a fixed descriptor.
    path = stage / f"{group}.parquet"
    schema = pq.read_schema(stage / parts[0])
    with pq.ParquetWriter(path, schema, compression="zstd") as writer:
        for part in parts:
            with pq.ParquetFile(stage / part) as source:
                for i in range(source.num_row_groups):
                    for batch in source.iter_batches(batch_size=common.BATCH_ROWS, row_groups=[i]):
                        writer.write_batch(batch)
    return path


def _owner(path):
    try:
        return (pq.read_schema(path).metadata or {}).get(OWNER)
    except (OSError, pa.ArrowInvalid):
        return None


def _publish_static(staged, output, group, owner):
    path = output / f"{group}.parquet"
    alternate = output / f"{group}--{owner}.parquet"
    if group not in ARTIFACT_TABLES:
        try:
            os.link(staged, path)  # Atomic first claim, even when another function produces this descriptor.
            return path
        except FileExistsError:
            if _owner(path) == owner.encode():
                staged.replace(path)
                return path
        except OSError as error:
            if error.errno not in (errno.EPERM, errno.EACCES, errno.ENOSYS, errno.ENOTSUP, errno.EXDEV):
                raise
    if alternate.exists() and _owner(alternate) != owner.encode():
        raise FileExistsError(f"Output already belongs to another producer: {alternate}")
    staged.replace(alternate)
    return alternate


def create_dissect_parser(function: str, multi_timestamp: bool = False):
    return type(
        f"{function}_DissectParser",
        (DissectParser,),
        {"multi_timestamp": multi_timestamp, "function": function}
    )