import pytest

from acd.l5x.export_l5x import ExportL5x


def test_parse_empty_modern_region_map():
    assert ExportL5x._parse_region_map(bytes(0x4A)) == []


@pytest.mark.parametrize("legacy", [False, True])
def test_parse_region_map_layout(legacy):
    entries = [
        (0x11111111, 1, 2, 3),
        (0x22222222, 4, 5, 6),
    ]

    if legacy:
        identifier_offset = 0x1C
        record = bytearray(identifier_offset + len(entries) * 16)
        record[0x18:0x1C] = (len(record) - 0x1C).to_bytes(4, "little")
    else:
        identifier_offset = 0x4E
        region_length = len(entries) * 16 + 4
        record = bytearray(identifier_offset + region_length - 4)
        record[0x4A:0x4E] = region_length.to_bytes(4, "little")

    expected = []
    for object_id, parent_id, unknown, sequence in entries:
        raw_entry = (
            parent_id.to_bytes(4, "little")
            + unknown.to_bytes(4, "little")
            + sequence.to_bytes(4, "little")
            + object_id.to_bytes(4, "little")
        )
        record[identifier_offset : identifier_offset + 16] = raw_entry
        expected.append((object_id, parent_id, unknown, sequence, raw_entry))
        identifier_offset += 16

    assert ExportL5x._parse_region_map(bytes(record)) == expected


def test_parse_region_map_rejects_truncated_record():
    record = bytearray(0x1C + 16)
    record[0x18:0x1C] = (32).to_bytes(4, "little")

    with pytest.raises(ValueError, match="Invalid Region Map length"):
        ExportL5x._parse_region_map(bytes(record))


def test_modern_region_map_wins_legacy_length_collision():
    record = bytearray(0x4E + 16)
    record[0x18:0x1C] = (len(record) - 0x1C).to_bytes(4, "little")
    record[0x4A:0x4E] = (20).to_bytes(4, "little")
    entry = (1, 2, 3, 4)
    record[0x4E:] = b"".join(value.to_bytes(4, "little") for value in entry)

    assert ExportL5x._parse_region_map(bytes(record)) == [
        (4, 1, 2, 3, bytes(record[0x4E:]))
    ]


def _modern_region_map(entries, stale_length=False):
    body = b"".join(
        (parent).to_bytes(4, "little") + (unknown).to_bytes(4, "little")
        + (seq).to_bytes(4, "little") + (oid).to_bytes(4, "little")
        for oid, parent, unknown, seq in entries
    )
    length = 20 if stale_length else len(body) + 4
    return bytes(0x4A) + length.to_bytes(4, "little") + body


def _copy(identifier, record, name="Region Map", record_type=0x101):
    return identifier, (5, 0, name, 0, record_type, record)


def test_largest_comps_copy_is_kept_when_it_decodes():
    small = _copy(0xFAFA, _modern_region_map([(1, 7, 0, 0)]))
    large = _copy(0xFDFD, _modern_region_map([(1, 7, 0, 0), (2, 7, 1, 1)]))
    assert ExportL5x._pick_comps_copy([small, large]) is large[1]


def test_region_map_copy_with_a_stale_length_falls_back_to_one_that_reads():
    current = _copy(0xFAFA, _modern_region_map([(1, 7, 0, 0), (2, 7, 1, 1)]))
    stale = _copy(0xFDFD, _modern_region_map([(1, 7, 0, 0), (9, 7, 1, 1), (8, 7, 2, 2)], stale_length=True))
    other_type = _copy(0xFAFA, _modern_region_map([(1, 7, 0, 0)]), record_type=0x202)
    assert ExportL5x._pick_comps_copy([stale, other_type, current]) is current[1]
    # nothing better: the largest stays
    assert ExportL5x._pick_comps_copy([stale, other_type]) is stale[1]


def test_rx_copy_that_does_not_parse_falls_back_to_one_that_does():
    import struct

    good = bytearray(74) + struct.pack("<II", 4, 0)       # modern Rx, no attributes
    struct.pack_into("<I", good, 74, len(good) - 74)
    broken = _copy(0xFDFD, b"\xff" * 200, name="Tag1")
    readable = _copy(0xFAFA, bytes(good), name="Tag1")
    assert ExportL5x._pick_comps_copy([broken, readable]) is readable[1]
