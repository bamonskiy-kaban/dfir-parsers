"""All event logs of one evidence share a fixed schema and one Parquet file."""
from __future__ import annotations

import json
import warnings
from datetime import datetime

import pyarrow as pa
from evtx import PyEvtxParser

from .common import FileParser, UTC_TIME, json_text, utf8


TEXT_FIELDS = (
    "Computer", "Channel", "Provider_Name", "Provider_Guid", "Provider_EventSourceName",
    "Keywords", "Correlation_ActivityID", "Correlation_RelatedActivityID", "Security_UserID",
    "TimeCreated_SystemTime",
)
INTEGER_FIELDS = {
    "EventID": pa.uint32(), "EventID_Qualifiers": pa.uint16(), "EventRecordID": pa.uint64(),
    "Version": pa.uint8(), "Level": pa.uint8(), "Task": pa.uint16(), "Opcode": pa.uint8(),
    "Execution_ProcessID": pa.uint32(), "Execution_ThreadID": pa.uint32(),
    "Execution_ProcessorID": pa.uint8(), "Execution_SessionID": pa.uint32(),
    "Execution_KernelTime": pa.uint32(), "Execution_UserTime": pa.uint32(),
    "Execution_ProcessorTime": pa.uint64(), "TimeCreated_RawTime": pa.uint64(),
}
EVENT_SCHEMA = pa.schema([
    ("ts", UTC_TIME), ("EventID", INTEGER_FIELDS["EventID"]),
    *((name, pa.string()) for name in TEXT_FIELDS),
    *((name, dtype) for name, dtype in INTEGER_FIELDS.items() if name != "EventID"),
    ("EventData", pa.string()), ("UserData", pa.string()), ("recovered", pa.bool_()),
    ("source_file", pa.string()), ("header_record_id", pa.uint64()), ("header_timestamp", pa.string()),
    ("SystemExtra", pa.string()), ("EventExtra", pa.string()),
])

ATTRIBUTE_KEYS = ("#attributes", "#attribute")


def _namespace(key):
    return key == "xmlns" or key.startswith("xmlns:")


def _attributes(node):
    for key in ATTRIBUTE_KEYS:
        for name, value in (node.get(key) or {}).items():
            if not _namespace(name):
                yield name, value


def clean_xml(node):
    """Remove XML wrappers. Preserve duplicate names, mixed content and attribute collisions."""
    if isinstance(node, list):
        return [clean_xml(item) for item in node]
    if not isinstance(node, dict):
        return node

    result = {}
    repeated = set()

    def put(name, value):
        if name not in result:
            result[name] = value
        elif name in repeated:
            result[name].append(value)
        else:
            result[name] = [result[name], value]
            repeated.add(name)

    for key, value in _attributes(node):
        put(key, clean_xml(value))
    for key, value in node.items():
        if key in ATTRIBUTE_KEYS or key == "#text":
            continue
        if key != "Data":
            put(key, clean_xml(value))
            continue
        # Some renderers return <Data Name="...">. Others already key the payload by name.
        unnamed = []
        for child in value if isinstance(value, list) else [value]:
            attrs = dict(_attributes(child)) if isinstance(child, dict) else {}
            name = attrs.pop("Name", None)
            if not isinstance(name, str) or not name:
                unnamed.append(clean_xml(child))
            else:
                body = {k: v for k, v in child.items() if k not in ATTRIBUTE_KEYS}
                body["#attributes"] = attrs
                put(name, clean_xml(body))
        if unnamed or value == []:
            put(key, unnamed if isinstance(value, list) else unnamed[0])
    if "#text" in node:
        value = clean_xml(node["#text"])
        if not result:
            return value
        put("value", value)
    return result


def _has_content(value):
    if isinstance(value, dict):
        return any(_has_content(v) for v in value.values())
    if isinstance(value, list):
        return any(_has_content(v) for v in value)
    if isinstance(value, str):
        return bool(value.strip())
    return value is not None


def _flatten_system(node, prefix=""):
    if not isinstance(node, dict):
        if prefix and node is not None:
            yield prefix, node
        return
    for key, value in _attributes(node):
        yield f"{prefix}_{key}" if prefix else key, value
    for key, value in node.items():
        if key == "#text":
            yield prefix, value
        elif key not in ATTRIBUTE_KEYS:
            yield from _flatten_system(value, f"{prefix}_{key}" if prefix else key)


def _unsigned(value, dtype):
    if isinstance(value, bool):
        raise ValueError(value)
    if isinstance(value, str):
        base = 16 if value.lower().startswith("0x") else 10
        value = int(value, base)
    if not isinstance(value, int) or not 0 <= value < (1 << dtype.bit_width):
        raise ValueError(value)
    return value


def event_row(record, source):
    data = record["data"]
    if not data or (isinstance(data, str) and not data.strip()):
        return None
    document = json.loads(data)
    event = document.get("Event") if isinstance(document, dict) else None
    if not isinstance(event, dict):
        return None

    row = {"source_file": source, "recovered": record["recovered"],
           "header_record_id": record.get("event_record_id"), "header_timestamp": record.get("timestamp")}
    extra = {}
    meaningful = False
    system = event.get("System")
    if system is not None and not isinstance(system, dict):
        extra["System"] = clean_xml(system)
    else:
        for key, value in _flatten_system(system):
            if value is None:
                continue
            meaningful |= _has_content(value)
            if key in INTEGER_FIELDS:
                try:
                    row[key] = _unsigned(value, INTEGER_FIELDS[key])
                except ValueError:
                    extra[key] = clean_xml(value)
            elif key in TEXT_FIELDS and not isinstance(value, (list, dict)):
                row[key] = utf8(value)
            else:
                extra[key] = clean_xml(value)
    if extra:
        row["SystemExtra"] = json_text(extra)
        meaningful |= _has_content(extra)

    created = row.get("TimeCreated_SystemTime")
    if created:
        try:
            stamp = datetime.fromisoformat(created)
        except ValueError:
            pass  # Preserve the original value, including invalid or incomplete timestamps.
        else:
            if stamp.tzinfo is not None:
                row["ts"] = stamp

    for name in ("EventData", "UserData"):
        if event.get(name) is not None:
            payload = clean_xml(event[name])
            row[name] = json_text(payload)
            meaningful |= _has_content(payload)
    rest = {k: clean_xml(v) for k, v in event.items()
            if k not in (*ATTRIBUTE_KEYS, "System", "EventData", "UserData")}
    attrs = dict(_attributes(event))
    if attrs:
        rest = clean_xml({**rest, "#attributes": attrs})
    if rest:
        row["EventExtra"] = json_text(rest)
        meaningful |= _has_content(rest)
    return row if meaningful else None


class EvtxParser(FileParser):
    group = "evtx"
    patterns = ("*.evtx",)
    schema = EVENT_SCHEMA

    def records(self, path):
        source = self.source_name(path)
        try:
            parser = PyEvtxParser(str(path), recover_records=True, number_of_threads=1,
                                  separate_json_attributes=False, indent=False, skip_errors=True)
            for record in parser.records_json():
                row = event_row(record, source)
                if row is not None:
                    yield row
        except Exception as error:
            error.add_note(f"Target: {str(path)}")
            warnings.warn(str(error), RuntimeWarning)
            yield None
            return


