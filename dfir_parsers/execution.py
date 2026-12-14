import csv
import json
import logging
import traceback
from concurrent.futures import ProcessPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
from multiprocessing import get_context
from pathlib import Path
from time import perf_counter
from uuid import uuid4

from dfir_parsers.config import EXTENDED_PARSERS


def run_parser(parser_name, target_root, output, log_dir: Path | None = None) -> dict:
    log_name = f"{parser_name}_{uuid4().hex}.log"
    log_path = Path.cwd() / "dfir_logs" / log_name if not log_dir else log_dir / log_name

    log_path.parent.mkdir(parents=True, exist_ok=True)

    with log_path.open(
            "x", encoding="utf-8", errors="backslashreplace", buffering=1
    ) as log:
        handler = logging.StreamHandler(log)
        handler.setFormatter(logging.Formatter(
            "%(asctime)s %(levelname)s %(name)s %(message)s"
        ))

        root = logging.getLogger()
        previous_level = root.level
        root.addHandler(handler)
        root.setLevel(logging.INFO)

        try:
            with redirect_stdout(log), redirect_stderr(log):
                print(parser_name, target_root)
                start = perf_counter()

                try:
                    parser_type = EXTENDED_PARSERS[parser_name]
                    parser = parser_type(target_root, output)
                    files = parser.parse()
                    status = "ok"
                except Exception:
                    files = []
                    status = "error"
                    traceback.print_exc()

                seconds = round(perf_counter() - start, 3)
                print(f"{status} | {seconds:.3f} s | files={len(files)}")

        finally:
            root.removeHandler(handler)
            root.setLevel(previous_level)
            handler.close()

    return {
        "status": status,
        "seconds": seconds,
        "files": files,
        "log_file": log_path,
    }


def run_parsers(parser_names: list[str], target_root, output, log_dir: Path | None = None, max_workers: int = 8) -> Path:
    cwd = Path.cwd()
    logs = cwd / "dfir_logs" if not log_dir else log_dir
    logs.mkdir(exist_ok=True)

    run_id = uuid4().hex[:12]
    report = cwd / f"dfir_summary_{run_id}.csv"
    jobs = []

    with ProcessPoolExecutor(
            max_workers=max_workers,
            mp_context=get_context("spawn"),
            max_tasks_per_child=1
    ) as pool:
        for i, name in enumerate(parser_names, 1):
            path = logs / f"{run_id}_{i:03d}_{name}.log"

            future = pool.submit(run_parser, name, target_root, output, log_dir=path)
            jobs.append((name, target_root, path, future))

    with report.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow([
            "parser",
            "target_root",
            "seconds",
            "status",
            "output_files",
            "log_file",
            "log_head",
        ])

        for parser_name, target_root, path, future in jobs:
            try:
                result = future.result()
            except Exception:
                with path.open(
                        "a", encoding="utf-8", errors="backslashreplace"
                ) as log:
                    traceback.print_exc(file=log)

                result = {
                    "status": "worker_error",
                    "seconds": None,
                    "files": [],
                }

            with path.open(encoding="utf-8", errors="replace") as log:
                head = log.read(1024)

            files = json.dumps(
                [str(p) for p in result["files"]],
                ensure_ascii=False,
            )

            writer.writerow([
                parser_name,
                target_root,
                result["seconds"],
                result["status"],
                files,
                path,
                head,
            ])

    return report
