"""The logical entries of ntfs_parser --mft (in timeline form) and --usn."""
from __future__ import annotations

from collections import defaultdict
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import timezone
from functools import lru_cache
from pathlib import Path
from struct import unpack_from
from warnings import warn

import pyarrow as pa
from dfir_ntfs import Attributes, MFT, USN, WSL

from .common import FileParser, UTC_TIME, utf8


def _utc(value):
    return value.replace(tzinfo=timezone.utc) if value is not None else None


def _path_lookup(mft):
    """Bound the cache to this volume and validate the reference's sequence number."""
    @lru_cache(maxsize=4096)
    def lookup(reference):
        number, sequence = MFT.DecodeFileRecordSegmentReference(reference)
        try:
            record = mft.get_file_record_by_number(number, sequence)
            paths = mft.build_full_paths(record)
        except MFT.MasterFileTableException:
            return None
        return utf8(paths[0]) if paths else None

    return lookup


MFT_SCHEMA = pa.schema([
    ("ts", UTC_TIME), ("ts_description", pa.string()), ("record_type", pa.string()), ("path", pa.string()),
    ("record_number", pa.uint64()), ("sequence_number", pa.uint16()), ("file_reference", pa.uint64()),
    ("in_use", pa.bool_()), ("is_directory", pa.bool_()), ("file_size", pa.int64()),
    ("filename", pa.string()), ("parent_record", pa.uint64()), ("parent_sequence", pa.uint16()),
    ("namespace", pa.uint8()), ("file_attributes", pa.uint32()), ("ads", pa.list_(pa.string())),
    ("lsn", pa.uint64()), ("si_usn", pa.uint64()), ("ts_filetime", pa.uint64()),
    ("filename_fragment", pa.string()), ("container_reference", pa.uint64()),
    ("source_row", pa.uint64()), ("source_file", pa.string()),
])
TIME_NAMES = ("Created", "Modified", "EntryModified", "Accessed")


@dataclass
class _MftEntry:
    """One compact upstream observation; several observations may refer to the same file."""
    fields: dict
    si: Attributes.StandardInformation | None = None
    fn: Attributes.FileName | None = None
    extra_times: tuple = ()

    def timeline(self, source, source_row, container):
        base = {**self.fields, "source_file": source, "source_row": source_row, "container_reference": container}
        ref = base.get("file_reference")
        if ref is not None:
            base["record_number"], base["sequence_number"] = MFT.DecodeFileRecordSegmentReference(ref)
        if self.fn is not None:
            fn = self.fn
            base.update(filename=utf8(fn.get_file_name()), namespace=fn.get_flags())
            parent = fn.get_parent_directory()
            # dfir_ntfs substitutes all ones when carving an overwritten parent reference.
            if parent != 0xffffffffffffffff:
                base["parent_record"], base["parent_sequence"] = MFT.DecodeFileRecordSegmentReference(parent)

        for prefix, attr, offset in (("SI", self.si, 0), ("FN", self.fn, 8)):
            if attr is not None:
                flags = attr.get_file_attributes()
                for label, ticks in zip(TIME_NAMES, unpack_from("<4Q", attr.value, offset)):
                    # Use the same microsecond conversion as the reference CLI; retain the exact raw ticks.
                    yield {**base, "ts_description": f"{prefix}.{label}", "file_attributes": flags,
                           "ts": _utc(Attributes.DecodeFiletime(ticks)), "ts_filetime": ticks}
        for label, stamp in self.extra_times:
            yield {**base, "ts_description": label, "ts": _utc(stamp)}
        if self.si is None and self.fn is None and not self.extra_times:
            yield base


def _wsl_attribute(ea):
    result = None
    for name, _, value in ea.data_parsed():
        if name == b"LXATTRB\x00":
            try:
                result = WSL.LXATTRB(value)
            except ValueError:
                continue
    return result


def _child_path(directory, filename):
    if directory == "/.":
        directory = ""
    if directory is None:
        directory = "<Unknown>"
    return utf8(MFT.PATH_SEPARATOR.join((directory, filename)))


def _directory_entry(kind, fn, directory, reference=None):
    fields = {"record_type": kind, "file_reference": reference, "path": _child_path(directory, fn.get_file_name()),
              "is_directory": bool(fn.get_file_attributes() & Attributes.DUP_FILE_NAME_INDEX_PRESENT),
              "file_size": fn.get_file_size()}
    return _MftEntry(fields, fn=fn)


class MftParser(FileParser):
    group = "mft"
    schema = MFT_SCHEMA
    patterns = ("$mft", "$mft.bin", "mft", "mft.bin", "*.mft")

    def records(self, path):
        source = self.source_name(path)
        with path.open("rb") as stream:
            mft = MFT.MasterFileTableParser(stream)
            lookup = _path_lookup(mft)
            source_row = 0
            for record in mft.file_records():
                try:
                    paths = mft.build_full_paths(record, include_attributes=True)
                except MFT.MasterFileTableException:
                    continue  # ntfs_parser --mft skips this entire file record too.
                reference = MFT.EncodeFileRecordSegmentReference(record.get_master_file_table_number(),
                                                                 record.get_sequence_number())
                for entry in self._entries(record, paths, reference, lookup):
                    source_row += 1
                    yield from entry.timeline(source, source_row, reference)

    @staticmethod
    def _entries(record, paths, reference, lookup):
        si = objid = wsl = index = size = None
        streams = set()
        is_dir = bool(record.get_flags() & MFT.FILE_FILE_NAME_INDEX_PRESENT)
        for attr in record.attributes():
            resident = isinstance(attr, MFT.AttributeRecordResident)
            kind = attr.type_code
            if kind == Attributes.ATTR_TYPE_DATA:
                if attr.name is not None:
                    streams.add(utf8(attr.name))
                elif size is None and (resident or attr.lowest_vcn == 0):
                    size = len(attr.value) if resident else attr.file_size
            elif resident:
                if kind == Attributes.ATTR_TYPE_STANDARD_INFORMATION and si is None:
                    si = attr.value_decoded()
                elif kind == Attributes.ATTR_TYPE_OBJECT_ID and objid is None:
                    objid = attr.value_decoded().get_timestamp()
                elif kind == Attributes.ATTR_TYPE_EA and wsl is None:
                    wsl = _wsl_attribute(attr.value_decoded())
                elif kind == Attributes.ATTR_TYPE_INDEX_ROOT and is_dir and index is None:
                    root = attr.value_decoded()
                    if root.get_indexed_attribute_type_code() == Attributes.ATTR_TYPE_FILE_NAME:
                        index = root

        times = []
        if objid is not None:
            times.append(("OBJID.Timestamp", objid))
        if wsl is not None:
            times.extend((("WSL.Modified", wsl.get_mtime()), ("WSL.Accessed", wsl.get_atime()),
                          ("WSL.InodeChanged", wsl.get_chtime())))
        fields = {"record_type": "File record", "file_reference": reference, "in_use": record.is_in_use(),
                  "is_directory": is_dir, "lsn": record.get_logfile_sequence_number(), "file_size": size,
                  "ads": sorted(streams), "si_usn": si.get_usn() if si is not None else None}
        for path, fn in paths or [(None, None)]:
            yield _MftEntry({**fields, "path": utf8(path) if path is not None else None}, si, fn, tuple(times))

        if index is not None:
            directory = paths[0][0] if paths else None
            for entry in index.index_entries():
                raw = entry.get_attribute()
                if raw is not None:
                    yield _directory_entry("Index record", Attributes.FileName(raw), directory, entry.get_file_reference())

        for slack in record.slack():
            for item in slack.carve(True):
                if isinstance(item, Attributes.FileName):
                    yield _directory_entry("Slack", item, lookup(item.get_parent_directory()))
                else:
                    fragment = utf8(item)
                    yield _MftEntry({"record_type": "Slack", "filename_fragment": fragment,
                                     "path": "<Unknown, likely the same as above>/"
                                             "<Can be partially overwritten or start with a wrong character>" + fragment})


EXTENTS = pa.list_(pa.struct([("offset", pa.int64()), ("length", pa.int64()), ("raw", pa.binary())]))
USN_SCHEMA = pa.schema([
    ("ts", UTC_TIME), ("filename", pa.string()), ("path", pa.string()), ("reason", pa.string()), ("usn", pa.uint64()),
    ("major_version", pa.uint16()), ("minor_version", pa.uint16()),
    ("file_reference", pa.string()), ("parent_reference", pa.string()),
    ("record_number", pa.uint64()), ("sequence_number", pa.uint16()),
    ("parent_record", pa.uint64()), ("parent_sequence", pa.uint16()),
    ("reason_mask", pa.uint32()), ("source_info", pa.uint32()), ("source_flags", pa.string()),
    ("security_id", pa.uint32()), ("file_attributes", pa.uint32()), ("remaining_extents", pa.uint32()),
    ("extent_size", pa.uint16()), ("extents", EXTENTS), ("ts_filetime", pa.uint64()),
    ("mft_source_file", pa.string()), ("source_file", pa.string()),
])


class UsnParser(FileParser):
    group = "usn"
    schema = USN_SCHEMA
    patterns = ("$j", "$j.bin", "$usnjrnl:$j", "$usnjrnl_$j", "$usnjrnl.$j", "$usnjrnl-$j",
                "$usnjrnl%3a$j", "$usnjrnl_j", "$usnjrnl_$j.bin", "usnjrnlj.bin", "*.usn")

    def __init__(self, target_root, output_dir, *, mft_path=None):
        super().__init__(target_root, output_dir)
        self.mft_path = Path(mft_path) if mft_path is not None else None

    def _find_mft(self, journal, candidates):
        if self.mft_path is not None:
            return self.mft_path
        directory = journal.parent
        boundary = self.target_root
        if journal == self.target_root:
            boundary = directory
            while boundary.name.casefold() in {"$extend", "$usnjrnl"}:
                boundary = boundary.parent
        while True:
            found = candidates(directory)
            if len(found) == 1:
                return found[0]
            if len(found) > 1:
                warn(f"Ambiguous MFT for {journal} in {directory}; use mft_path for an explicit match.", stacklevel=2)
                return None
            if directory == boundary or directory == directory.parent:
                return None
            directory = directory.parent

    def records(self, path):
        yield from self.records_from_sources([path])

    def records_from_sources(self, sources):
        @lru_cache(maxsize=256)
        def candidates(directory):
            found = []
            for p in directory.iterdir():
                if not MftParser.matches_name(p.name):
                    continue
                if p.is_file():
                    found.append(p)
                elif p.name.casefold() in {"mft", "$mft"} and p.is_dir() and not p.is_symlink():
                    found.extend(f for f in p.iterdir() if MftParser.matches_name(f.name) and f.is_file())
            return found

        by_mft = defaultdict(list)
        for source in sources:
            by_mft[self._find_mft(source, candidates)].append(source)
        for mft_path, journals in by_mft.items():
            with ExitStack() as stack:
                lookup = label = None
                if mft_path is not None:
                    handle = stack.enter_context(mft_path.open("rb"))
                    lookup = _path_lookup(MFT.MasterFileTableParser(handle))
                    base = self.target_root.parent if self.target_root.is_file() else self.target_root
                    label = utf8(mft_path.relative_to(base).as_posix() if mft_path.is_relative_to(base) else mft_path)
                for path in journals:
                    try:
                        yield from self._journal(path, lookup, label)
                    except Exception as error:
                        error.add_note(f"USN journal: {path}; MFT: {mft_path}")
                        raise

    def _journal(self, path, lookup, mft_source):
        source = self.source_name(path)
        with path.open("rb") as stream:
            for record in USN.ChangeJournalParser(stream).usn_records():
                major = record.get_major_version()
                file_id = record.get_file_reference_number()
                parent_id = record.get_parent_file_reference_number()
                width = 16 if major == 2 else 32
                reason = record.get_reason()
                flags = record.get_source_info()
                row = {
                    "source_file": source, "usn": record.get_usn(), "major_version": major,
                    "minor_version": record.get_minor_version(), "file_reference": f"{file_id:0{width}x}",
                    "parent_reference": f"{parent_id:0{width}x}", "reason_mask": reason,
                    "reason": USN.ResolveReasonCodes(reason), "source_info": flags, "source_flags": USN.ResolveSourceCodes(flags),
                    "mft_source_file": mft_source, "path": lookup(file_id) if lookup is not None else None,
                }
                if major == 2:
                    row["record_number"], row["sequence_number"] = MFT.DecodeFileRecordSegmentReference(file_id)
                    row["parent_record"], row["parent_sequence"] = MFT.DecodeFileRecordSegmentReference(parent_id)
                if major in (2, 3):
                    ticks, = unpack_from("<Q", record.record_raw, 32 + record.offset_increment)
                    row.update(ts_filetime=ticks, ts=_utc(record.get_timestamp()), filename=utf8(record.get_file_name()),
                               security_id=record.get_security_id(), file_attributes=record.get_file_attributes())
                else:
                    row.update(remaining_extents=record.get_remaining_extents(), extent_size=record.get_extent_size(),
                               extents=[{"raw": e} if isinstance(e, bytes) else {"offset": e[0], "length": e[1]}
                                        for e in record.extents()])
                yield row
