from config import PARSERS
from info import get_target_info
from execution import run_parser, run_parsers


if __name__ == "__main__":
    out = "out"
    target = "/storage/cases/frt/win/dc3/01_rawlake"

    parser_names = [key for key in PARSERS.keys()]

    run_parsers(parser_names, target, out)