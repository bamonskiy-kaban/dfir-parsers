import argparse
import uuid
from pathlib import Path

from .config import PARSERS
from .execution import run_parser, run_parsers
from .info import get_target_info

LOGS_DIR = Path.cwd() / "dfir_logs"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dfir", description="Runs DFIR parsers")
    parser.add_argument("-t", "--target", type=Path, required=True)

    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init")

    triage_command = commands.add_parser("triage")
    triage_command.add_argument("-o", "--output", type=Path, required=True)
    run_command = commands.add_parser("run")
    run_command.add_argument("parser")
    run_command.add_argument("-o", "--output", type=Path, required=True)
    args = parser.parse_args(argv)

    try:
        LOGS_DIR.mkdir(exist_ok=True)
        if args.command == "init":
            get_target_info(args.target, LOGS_DIR)
        elif args.command == "triage":
            parser_names = [key for key in PARSERS.keys()]
            run_parsers(parser_names, args.target, args.output, log_dir=LOGS_DIR)
        elif args.command == "run":
            run_parser(args.parser, args.target, args.output, log_path=LOGS_DIR / f"run-{args.parser}-{uuid.uuid4().hex}.log")
        return 0
    except Exception as e:
        print(e)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
