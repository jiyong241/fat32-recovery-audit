"""Read-only FAT32 geometry, directory parsing and conservative recovery plans."""
from dataclasses import dataclass

MASK = 0x0FFFFFFF
EOC = 0x0FFFFFF8
MAX_ROOT = 2 * 1024 * 1024


def uint(data, offset, width=2):
    return int.from_bytes(data[offset:offset + width], "little")


def read_at(stream, offset, count):
    stream.seek(offset)
    block = stream.read(count)
    if len(block) != count:
        raise ValueError(f"Short read at byte {offset}")
    return block


@dataclass(frozen=True)
class Geometry:
    base: int
    sector_size: int
    sectors_per_cluster: int
    reserved: int
    fats: int
    fat_sectors: int
    total_sectors: int
    root: int
    cluster_count: int
    checked_copies: tuple

    @property
    def cluster_size(self):
        return self.sector_size * self.sectors_per_cluster

    @property
    def first_data_sector(self):
        return self.reserved + self.fats * self.fat_sectors

    def check(self, cluster):
        if not 2 <= cluster <= self.cluster_count + 1:
            raise ValueError(f"Cluster {cluster} is outside the volume")

    def offset(self, cluster):
        self.check(cluster)
        return (self.base + self.first_data_sector * self.sector_size
                + (cluster - 2) * self.cluster_size)


def geometry(stream, base=0):
    """Use a byte offset for a volume inside a larger raw disk image."""
    size = stream.seek(0, 2)
    if base < 0 or base + 512 > size:
        raise ValueError("Volume offset outside image")
    b = read_at(stream, base, 512)
    sector, spc, reserved, fats = uint(b, 11), b[13], uint(b, 14), b[16]
    total, length, flags, root = uint(b, 32, 4), uint(b, 36, 4), uint(b, 40), uint(b, 44, 4)
    if b[510:] != b"\x55\xaa" or b[0] not in (0xE9, 0xEB):
        raise ValueError("Missing FAT boot signature or jump")
    if sector not in (512, 1024, 2048, 4096) or spc not in (1, 2, 4, 8, 16, 32, 64, 128):
        raise ValueError("Invalid sector or cluster size")
    if (not reserved or not length or fats not in (1, 2) or
            any(uint(b, x) for x in (17, 19, 22, 42))):
        raise ValueError("Unsupported FAT32 parameters")
    if base + total * sector > size:
        raise ValueError("Volume extends beyond the image")
    clusters = (total - reserved - fats * length) // spc
    if not 65525 <= clusters <= 0x0FFFFFEE or length * sector < 4 * (clusters + 2):
        raise ValueError("Inconsistent FAT32 cluster count or FAT capacity")
    copies = (flags & 15,) if flags & 0x80 else tuple(range(fats))
    if max(copies) >= fats:
        raise ValueError("Invalid active FAT number")
    g = Geometry(base, sector, spc, reserved, fats, length, total, root, clusters, copies)
    g.check(root)
    return g


def fat_values(stream, g, cluster):
    g.check(cluster)
    values = []
    for copy in g.checked_copies:
        off = g.base + (g.reserved + copy * g.fat_sectors) * g.sector_size + 4 * cluster
        values.append(uint(read_at(stream, off, 4), 0, 4) & MASK)
    return values


def root_chain(stream, g):
    chain, seen = [], set()
    cluster = g.root
    while True:
        g.check(cluster)
        if cluster in seen or (len(chain) + 1) * g.cluster_size > MAX_ROOT:
            raise ValueError("Cyclic or oversized root directory")
        seen.add(cluster)
        chain.append(cluster)
        values = fat_values(stream, g, cluster)
        if len(set(values)) != 1:
            raise ValueError("Root FAT copies disagree")
        cluster = values[0]
        if cluster >= EOC:
            return chain


def checksum(alias):
    value = 0
    for byte in alias:
        value = (((value >> 1) | ((value & 1) << 7)) + byte) & 255
    return value


def name_hint(slots, short):
    """Deleted LFN ordinals are lost. Report only a conditional name hypothesis."""
    if not slots or len(slots) > 20:
        return None
    if any(e[12] != 0 or e[26:28] != b"\0\0" for e in slots):
        return None
    payload = b"".join(s[1:11] + s[14:26] + s[28:32] for s in reversed(slots))
    try:
        name, _, pad = payload.decode("utf-16le").partition("\0")
    except UnicodeDecodeError:
        return None
    if (not name or len(name) > 255 or any(c != "\uffff" for c in pad)
            or "\uffff" in name or not name.isprintable()
            or any(c in name for c in '/\\:*?"<>|')):
        return None
    # A narrow ASCII hypothesis: the long name and original alias began alike.
    initial = name[0].upper()
    if len(initial) != 1 or not initial.isascii() or not initial.isalnum():
        return None
    key = checksum(initial.encode("ascii") + short[1:11])
    return name if all(s[13] == key for s in slots) else None


def root_entries(stream, g, chain):
    slots = []
    for cluster in chain:
        start = g.offset(cluster)
        data = read_at(stream, start, g.cluster_size)
        for i in range(0, len(data), 32):
            e = data[i:i + 32]
            if e[0] == 0:
                return
            if e[11] == 0x0F:
                slots = (slots + [e])[-21:] if e[0] == 0xE5 else []
                continue
            hint = name_hint(slots, e) if e[0] == 0xE5 else None
            slots = []
            if e[11] & 0x08:
                continue
            cluster_id = ((uint(e, 20) << 16) | uint(e, 26)) & MASK
            suffix = "".join(chr(x) if 32 <= x < 127 else "?" for x in e[1:11])
            alias = "?" + suffix[:7].rstrip()
            if suffix[7:].strip():
                alias += "." + suffix[7:].rstrip()
            yield dict(entry_offset=start + i, entry_hex=e.hex(), deleted=e[0] == 0xE5,
                       directory=bool(e[11] & 0x10), cluster=cluster_id,
                       size=uint(e, 28, 4), alias=alias, name_hint=hint,
                       reserved_attributes=bool(e[11] & 0xC0))


def plan(stream, g, entry, protected):
    """A free contiguous span is a hypothesis. Never jump over allocated clusters."""
    c, length = entry["cluster"], entry["size"]
    count = (length + g.cluster_size - 1) // g.cluster_size
    end = c + count - 1
    if entry["reserved_attributes"]:
        return dict(decision="invalid attributes")
    if not length:
        return dict(decision="empty entry")
    if c < 2 or end > g.cluster_count + 1:
        return dict(decision="outside volume")
    start = g.offset(c)
    result = dict(first_cluster=c, last_cluster=end, cluster_count=count,
                  byte_start=start, byte_stop=start + length,
                  excluded_slack=count * g.cluster_size - length)
    for cluster in range(c, end + 1):
        values = fat_values(stream, g, cluster)
        if cluster in protected:
            reason = "root or live start"
        elif len(set(values)) > 1:
            reason = "FAT disagreement"
        elif values[0] != 0:
            reason = "nonfree cluster"
        else:
            continue
        return dict(result, decision=reason, conflict_cluster=cluster, values=values)
    return dict(result, decision="free span")


def scan(stream, base=0):
    g = geometry(stream, base)
    chain = root_chain(stream, g)
    entries = list(root_entries(stream, g, chain))
    protected = set(chain) | {e["cluster"] for e in entries if not e["deleted"]}
    records = []
    for e in entries:
        if e["deleted"] and not e["directory"]:
            records.append(dict(e, **plan(stream, g, e, protected)))
    return g, chain, records
