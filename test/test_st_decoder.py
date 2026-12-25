import sqlite3
import struct
from types import SimpleNamespace

from acd.l5x.st_decoder import STDecoder


def _line(text_bytes: bytes) -> bytes:
    return b"\x00" * 6 + b"\xff\xfe\xff" + bytes([len(text_bytes) // 2]) + text_bytes


def _exporter():
    """Two programs: ProgA's routine CalcDemo reads its own tag, ProgB's tag, a
    controller tag and a module input."""
    db = sqlite3.connect(":memory:")
    cur = db.cursor()
    cur.execute("CREATE TABLE comps(object_id int, parent_id int, comp_name text, "
                "seq_number int, record_type int, record BLOB NOT NULL)")
    cur.execute("CREATE TABLE nameless(object_id int, parent_id int, record BLOB NOT NULL)")
    comps = [
        (1, 0, "RxProgramCollection"), (10, 1, "ProgA"), (11, 1, "ProgB"),
        (20, 10, "RxTagCollection"), (21, 10, "RxRoutineCollection"), (30, 11, "RxTagCollection"),
        (40, 0, "RxTagCollection"),
        (0x64, 20, "OwnRate"), (0x65, 30, "FarBound"), (0x6A, 40, "GlobalGo"),
        (200, 21, "CalcDemo"), (0x12C, 0, "Rack"),
    ]
    cur.executemany("INSERT INTO comps VALUES (?, ?, ?, 0, 0, x'')", comps)
    lines = {
        600: _line("@64@ := @65@ + 1;".encode("utf-16-le")),
        601: _line("IF @6A@ AND &0000012c:1:I.Data.0 THEN".encode("utf-16-le")),
        602: _line("x".encode("utf-16-le") + b"\x00\xd8" + ";".encode("utf-16-le")),  # lone surrogate
    }
    index = bytes(22) + b"".join(struct.pack("<I", oid) for oid in lines)
    rows = [(500, 200, b"d"), (501, 500, b"a"), (502, 501, index)]
    rows += [(oid, 502, rec) for oid, rec in lines.items()]
    cur.executemany("INSERT INTO nameless VALUES (?, ?, ?)", rows)
    return SimpleNamespace(_cur=cur, _id_to_name={oid: name for oid, _, name in comps})


def test_st_names_are_scoped_and_module_references_resolved():
    assert STDecoder(_exporter()).decode(200) == [
        r"OwnRate := \ProgB.FarBound + 1;",
        "IF GlobalGo AND Rack:1:I.Data.0 THEN",
        "x\ufffd;",
    ]
