import json
import traceback

from pathlib import Path
from tempfile import TemporaryDirectory

EXCLUDE_KEYS = (
    "hostname", "domain", "_source", "_classification", "_generated", "_version", "_recorddescriptor", "_type"
)


def get_target_info(target_path: Path, log_dir: Path | None = None) -> None:
    from dissect.target import Target
    from flow.record import JsonRecordPacker

    log_path = Path.cwd() / "dfir_logs" / "target_info.log" if not log_dir else log_dir / "target_info.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)

    output = Path.cwd() / Path("target_info.jsonl")
    packer = JsonRecordPacker()

    with log_path.open("w", encoding="utf-8") as log:
        try:
            target = Target.open(target_path)
            os_name = target.os
            if not isinstance(os_name, str) or not os_name.strip():
                raise ValueError("Unable to determine the operating system")

            def optional(label, collect, fallback):
                try:
                    return collect()
                except Exception:
                    print(f"[{label}]", file=log)
                    traceback.print_exc(file=log)
                    return fallback

            def records(generator):
                result = []
                for record in generator():
                    packed = packer.pack_obj(record)
                    result.append({key: value for key, value in packed.items() if key not in EXCLUDE_KEYS})
                return result

            base = {"os": os_name}
            fields = [
                "hostname", "domain", "architecture",
                "version", "timezone", "ips", "language"
            ]

            for field in fields:
                base[field] = optional(field, lambda attr=field: getattr(target, attr), None)

            description = {
                "base": base,
                "sid": optional("sid", lambda: records(target.sid), []),
                "users": optional("users", lambda: records(target.users), []),
                "interfaces": optional("interfaces", lambda: records(target.network.interfaces), [])
            }

            with TemporaryDirectory(prefix=".target-info", dir=output.parent) as tmp:
                out = Path(tmp) / output.name
                with out.open("w", encoding="utf-8", newline="\n") as file:
                    json.dump(description, file, default=packer.pack_obj, ensure_ascii=False)
                    file.write("\n")
                out.replace(output)
        except Exception:
            traceback.print_exc(file=log)
            raise

        if log_path.stat().st_size == 0:
            log_path.unlink()
        else:
            print(f"See {log_path} for details on unavailable metadata fields")
