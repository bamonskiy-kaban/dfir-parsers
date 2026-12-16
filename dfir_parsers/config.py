from .evtx import EvtxParser
from .bodyfile import  BodyfileParser
from .ntfs import MftParser, UsnParser
from .dissect import create_dissect_parser

PARSERS = {
    "mft": MftParser,
    "usn": UsnParser,
    "evtx": EvtxParser,
    "bodyfile": BodyfileParser,
    "amcache": create_dissect_parser("amcache", multi_timestamp=True),
    "shimcache": create_dissect_parser("shimcache"),
    "tasks": create_dissect_parser("tasks"),
    "runkeys": create_dissect_parser("runkeys"),
    "services": create_dissect_parser("services"),
    "cim": create_dissect_parser("cim"),
    "regf": create_dissect_parser("regf"),
    "sam": create_dissect_parser("sam"),
    "sru": create_dissect_parser("sru"),
    "applications": create_dissect_parser("applications"),
    "clsid": create_dissect_parser("clsid"),
    "recyclebin": create_dissect_parser("recyclebin"),
    "shellbags": create_dissect_parser("shellbags", multi_timestamp=True),
    "userassist": create_dissect_parser("userassist"),
    "bam": create_dissect_parser("bam"),
    "prefetch": create_dissect_parser("prefetch"),
    "lnk": create_dissect_parser("lnk", multi_timestamp=True),
    "jumplist": create_dissect_parser("jumplist", multi_timestamp=True),
    "powershell_history": create_dissect_parser("powershell_history"),
    "ual": create_dissect_parser("ual"),
    "defender": create_dissect_parser("defender"),
    "mru": create_dissect_parser("mru"),
    "browser": create_dissect_parser("browser"),
    "webserver": create_dissect_parser("webserver"),
    "ssh": create_dissect_parser("ssh"),
    "openvpn": create_dissect_parser("openvpn"),
    "wireguard": create_dissect_parser("wireguard"),
    "vmware": create_dissect_parser("vmware"),
    "wtmp": create_dissect_parser("wtmp"),
    "btmp": create_dissect_parser("btmp"),
    "messages": create_dissect_parser("messages"),
    "syslog": create_dissect_parser("syslog"),
    "lastlog": create_dissect_parser("lastlog"),
    "journal": create_dissect_parser("journal"),
    "authlog": create_dissect_parser("authlog"),
    "audit": create_dissect_parser("audit"),
    "atop": create_dissect_parser("atop"),
    "packagemanager": create_dissect_parser("packagemanager"),
    "cronjobs": create_dissect_parser("cronjobs"),
    "iptables": create_dissect_parser("iptables"),
    "bashhistory": create_dissect_parser("bashhistory"),
    "wget": create_dissect_parser("wget"),
}

# TODO: evtx carving
EXTENDED_PARSERS = {
    **PARSERS
}