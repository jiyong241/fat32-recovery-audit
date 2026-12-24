"""Generate an artificial FAT32 layout for reproducible recovery exercises."""
import argparse
from hashlib import sha256
from pathlib import Path
import struct

SECTOR = 512
RESERVED = 32
FAT_LENGTH = 513
COUNT = 65536
DATA = RESERVED + 2 * FAT_LENGTH
SIZE = (DATA + COUNT) * SECTOR
END = 0x0FFFFFFF
PAYLOAD = bytes(i % 251 for i in range(700))
REFERENCE = sha256(PAYLOAD).hexdigest()


def address(c):
    return (DATA + c - 2) * SECTOR


def write_at(stream, offset, data):
    stream.seek(offset)
    stream.write(data)


def set_fat(f, cluster, value, copies=(0, 1), base=0):
    for copy in copies:
        pos = base + (RESERVED + copy * FAT_LENGTH) * SECTOR + 4 * cluster
        write_at(f, pos, struct.pack("<I", value))


def entry(alias, start, length, flags=32):
    row = bytearray(32)
    row[:11] = alias
    assert len(row) == 32
    row[11] = flags
    struct.pack_into("<H", row, 20, start >> 16)
    struct.pack_into("<HI", row, 26, start & 65535, length)
    return row


def create(path, base=0):
    """Write a parser fixture. It is deliberately not a mountable OS image."""
    with Path(path).open("xb") as f:
        f.truncate(base + SIZE)
        b = bytearray(SECTOR)
        b[:11] = b"\xeb\x58\x90TESTFAT "
        struct.pack_into("<HBHB", b, 11, SECTOR, 1, RESERVED, 2)
        b[21] = 0xF8
        struct.pack_into("<IIHHIHH", b, 32, SIZE // SECTOR, FAT_LENGTH, 0, 0, 2, 1, 6)
        b[82:90] = b"FAT32   "
        b[510:] = b"\x55\xaa"
        write_at(f, base, b)
        write_at(f, base + 6 * SECTOR, b)
        for c, v in ((0, 0x0FFFFFF8), (1, END), (2, END), (21, END)):
            set_fat(f, c, v, base=base)
        set_fat(f, 31, END, (1,), base)
        directory = [
            entry(b"\xe5LEAN   DAT", 10, 700),
            entry(b"\xe5EUSED  DAT", 20, 700),
            entry(b"\xe5IRROR  DAT", 30, 700),
            entry(b"\xe5PLIT   DAT", 40, 700),
            entry(b"\xe5ADSPAN DAT", COUNT + 1, 700),
            entry(b"\xe5MPTY   DAT", 0, 0),
            entry(b"LIVE    DAT", 70, 11),
            entry(b"\xe5TART   DAT", 70, 11),
            entry(b"\xe5OLDER     ", 80, 0, 16),
        ]
        write_at(f, base + address(2), b"".join(directory))
        write_at(f, base + address(10), PAYLOAD + b"S" * 324)
        write_at(f, base + address(20), PAYLOAD)
        write_at(f, base + address(30), PAYLOAD)
        write_at(f, base + address(40), PAYLOAD[:512])
        write_at(f, base + address(41), b"X" * 512)
        write_at(f, base + address(50), PAYLOAD[512:])
        write_at(f, base + address(70), b"live record")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("image", type=Path)
    args = p.parse_args()
    create(args.image)
    print(f"Created {args.image.name}. The original 700-byte payload has SHA-256")
    print(REFERENCE)
    print(f'python audit.py "{args.image}" demo_result --sha256 {REFERENCE}')
