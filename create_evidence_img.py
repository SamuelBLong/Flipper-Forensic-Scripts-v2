#!/usr/bin/env python3
"""Create an MBR + FAT32 image labeled EVIDENCE and add payload scripts.

Optional / legacy helper. The HID-only BadUSB payloads write to an examiner
USB stick labeled EVIDENCE; they do not mount this image. The image remains
useful if you present it with the Flipper Mass Storage app or other firmware.
Windows should assign a drive letter and show the volume label EVIDENCE.
"""

from __future__ import annotations

import struct
import time
from pathlib import Path

SECTOR = 512
PARTITION_START = 2048
RESERVED_SECTORS = 32
NUM_FATS = 2
SECTORS_PER_CLUSTER = 1
ROOT_CLUSTER = 2
FSINFO_SECTOR = 1
BACKUP_BOOT_SECTOR = 6
DEFAULT_SIZE_MB = 16
LABEL = "EVIDENCE"
EOC = 0x0FFFFFFF

ROOT = Path(__file__).resolve().parent


def _fat_time(ts: float | None = None) -> tuple[int, int]:
    t = time.localtime(ts if ts is not None else time.time())
    fat_date = ((t.tm_year - 1980) << 9) | (t.tm_mon << 5) | t.tm_mday
    fat_time = (t.tm_hour << 11) | (t.tm_min << 5) | (t.tm_sec // 2)
    return fat_date, fat_time


def _pad_label(label: str) -> bytes:
    raw = label.upper().encode("ascii", "replace")[:11]
    return raw.ljust(11, b" ")


def lfn_checksum(name11: bytes) -> int:
    s = 0
    for b in name11:
        s = ((s & 1) << 7) + (s >> 1) + b
        s &= 0xFF
    return s


def short83(name: str, used: set[bytes]) -> bytes:
    """Build a unique 8.3 name (uppercase, space padded)."""
    name = name.replace("/", "\\")
    base = name.split("\\")[-1]
    if base == ".":
        return b".          "
    if base == "..":
        return b"..         "
    stem, dot, ext = base.upper().partition(".")
    stem_ok = "".join(c if c.isalnum() or c in "_-" else "_" for c in stem)
    ext_ok = "".join(c if c.isalnum() or c in "_-" else "_" for c in ext)[:3]
    candidate = (stem_ok[:8].ljust(8) + ext_ok.ljust(3)).encode("ascii")
    if candidate not in used and len(stem_ok) <= 8:
        used.add(candidate)
        return candidate
    # Numeric tail
    for i in range(1, 100):
        tail = f"~{i}"
        head = stem_ok[: 8 - len(tail)] + tail
        candidate = (head.ljust(8) + ext_ok.ljust(3)).encode("ascii")
        if candidate not in used:
            used.add(candidate)
            return candidate
    raise RuntimeError(f"cannot allocate 8.3 name for {name}")


def _dir_entry(name11: bytes, attr: int, cluster: int, size: int, date: int, ftime: int) -> bytes:
    return struct.pack(
        "<11sBBBHHHHHHHI",
        name11,
        attr,
        0,
        0,
        ftime,
        date,
        date,
        (cluster >> 16) & 0xFFFF,
        ftime,
        date,
        cluster & 0xFFFF,
        size,
    )


def _lfn_entries(long_name: str, name11: bytes) -> list[bytes]:
    # UTF-16 code units plus a terminating NUL if it does not fill a 13-char slot exactly
    # encode gives bytes; convert to uint16
    chars = list(long_name.encode("utf-16le"))
    u16 = [chars[i] | (chars[i + 1] << 8) for i in range(0, len(chars), 2)]
    u16.append(0x0000)
    while len(u16) % 13 != 0:
        u16.append(0xFFFF)
    chunks = [u16[i : i + 13] for i in range(0, len(u16), 13)]
    chk = lfn_checksum(name11)
    entries = []
    for idx, chunk in enumerate(chunks, start=1):
        seq = idx
        if idx == len(chunks):
            seq |= 0x40
        data = bytearray(32)
        data[0] = seq

        def pack_chars(offset: int, values: list[int]) -> None:
            for i, v in enumerate(values):
                struct.pack_into("<H", data, offset + i * 2, v)

        pack_chars(1, chunk[0:5])
        data[11] = 0x0F
        data[12] = 0
        data[13] = chk
        pack_chars(14, chunk[5:11])
        struct.pack_into("<H", data, 26, 0)
        pack_chars(28, chunk[11:13])
        entries.append(bytes(data))
    # Stored last-seq first
    entries.reverse()
    return entries


def _compute_fat_layout(partition_sectors: int) -> tuple[int, int]:
    fat_sectors = 1
    while True:
        data_sectors = partition_sectors - RESERVED_SECTORS - (NUM_FATS * fat_sectors)
        if data_sectors <= 0:
            raise RuntimeError("partition too small for FAT32")
        cluster_count = data_sectors // SECTORS_PER_CLUSTER
        needed = ((cluster_count + 2) * 4 + SECTOR - 1) // SECTOR
        if needed == fat_sectors:
            # Official FAT32 minimum is 65525 clusters (~36 MiB with this
            # 512-byte-cluster layout). Flipper gadget images are often
            # smaller so Explorer/Defender have less to scan over slow SPI.
            # Windows still mounts these when the BPB is FAT32 (root cluster,
            # FAT32 fields, partition type 0x0C). Require only a usable
            # cluster count so the default 16 MiB image can be built.
            if cluster_count < 16:
                raise RuntimeError(f"cluster count {cluster_count} too small for FAT32")
            return fat_sectors, cluster_count
        fat_sectors = needed


def _boot_sector(partition_sectors: int, fat_sectors: int, serial: int, label: str, hidden: int) -> bytes:
    lab = _pad_label(label)
    boot = bytearray(SECTOR)
    boot[0:3] = b"\xeb\x58\x90"
    boot[3:11] = b"MSDOS5.0"
    struct.pack_into("<H", boot, 0x0B, SECTOR)
    boot[0x0D] = SECTORS_PER_CLUSTER
    struct.pack_into("<H", boot, 0x0E, RESERVED_SECTORS)
    boot[0x10] = NUM_FATS
    struct.pack_into("<H", boot, 0x11, 0)
    struct.pack_into("<H", boot, 0x13, 0)
    boot[0x15] = 0xF8
    struct.pack_into("<H", boot, 0x16, 0)
    struct.pack_into("<H", boot, 0x18, 63)
    struct.pack_into("<H", boot, 0x1A, 255)
    struct.pack_into("<I", boot, 0x1C, hidden)
    struct.pack_into("<I", boot, 0x20, partition_sectors)
    struct.pack_into("<I", boot, 0x24, fat_sectors)
    struct.pack_into("<H", boot, 0x28, 0)
    struct.pack_into("<H", boot, 0x2A, 0)
    struct.pack_into("<I", boot, 0x2C, ROOT_CLUSTER)
    struct.pack_into("<H", boot, 0x30, FSINFO_SECTOR)
    struct.pack_into("<H", boot, 0x32, BACKUP_BOOT_SECTOR)
    boot[0x40] = 0x80
    boot[0x42] = 0x29
    struct.pack_into("<I", boot, 0x43, serial)
    boot[0x47:0x52] = lab
    boot[0x52:0x5A] = b"FAT32   "
    boot[0x5A:0x1FE] = b"\x90" * (0x1FE - 0x5A)
    stub = (
        b"\x0e\x1f\xbe\x77\x7c\xac\x22\xc0\x74\x0b\x56\xb4\x0e\xbb\x07\x00\xcd\x10\x5e\xeb\xf0\x32\xe4\xcd\x16\xcd\x19"
    )
    boot[0x5A : 0x5A + len(stub)] = stub
    msg = b"Non-bootable evidence image."
    boot[0x77 : 0x77 + len(msg)] = msg
    boot[0x1FE:0x200] = b"\x55\xaa"
    return bytes(boot)


def _fsinfo(free_clusters: int, next_free: int) -> bytes:
    info = bytearray(SECTOR)
    struct.pack_into("<I", info, 0x000, 0x41615252)
    struct.pack_into("<I", info, 0x1E4, 0x61417272)
    struct.pack_into("<I", info, 0x1E8, free_clusters)
    struct.pack_into("<I", info, 0x1EC, next_free)
    struct.pack_into("<I", info, 0x1FC, 0xAA550000)
    return bytes(info)


def _mbr(partition_sectors: int, start: int) -> bytes:
    mbr = bytearray(SECTOR)
    mbr[0x1BE] = 0x00
    mbr[0x1BF:0x1C2] = b"\x00\x02\x00"
    mbr[0x1C2] = 0x0C
    mbr[0x1C3:0x1C6] = b"\xfe\xff\xff"
    struct.pack_into("<I", mbr, 0x1C6, start)
    struct.pack_into("<I", mbr, 0x1CA, partition_sectors)
    mbr[0x1FE:0x200] = b"\x55\xaa"
    return bytes(mbr)


class Fat32Image:
    def __init__(self, size_mb: int = DEFAULT_SIZE_MB, label: str = LABEL):
        self.size = size_mb * 1024 * 1024
        self.label = label
        self.total_sectors = self.size // SECTOR
        self.partition_sectors = self.total_sectors - PARTITION_START
        self.fat_sectors, self.cluster_count = _compute_fat_layout(self.partition_sectors)
        self.serial = int(time.time()) & 0xFFFFFFFF
        self.date, self.ftime = _fat_time()
        self.fat = [0] * (self.cluster_count + 2)
        self.fat[0] = 0x0FFFFFF8
        self.fat[1] = EOC
        self.cluster_data: dict[int, bytearray] = {}
        self.next_free = ROOT_CLUSTER
        # Allocate root
        root = self.alloc_cluster()
        assert root == ROOT_CLUSTER
        self.dirs: dict[int, list[bytes]] = {ROOT_CLUSTER: []}
        self.used83: dict[int, set[bytes]] = {ROOT_CLUSTER: set()}
        # Volume label in root
        self.dirs[ROOT_CLUSTER].append(_dir_entry(_pad_label(label), 0x08, 0, 0, self.date, self.ftime))

    def alloc_cluster(self) -> int:
        n = self.next_free
        if n >= self.cluster_count + 2:
            raise RuntimeError("out of clusters")
        self.next_free = n + 1
        self.fat[n] = EOC
        self.cluster_data[n] = bytearray(SECTOR * SECTORS_PER_CLUSTER)
        return n

    def write_chain(self, data: bytes) -> int:
        if not data:
            data = b"\x00"
        cs = SECTOR * SECTORS_PER_CLUSTER
        chunks = [data[i : i + cs] for i in range(0, len(data), cs)]
        first = None
        prev = None
        for chunk in chunks:
            n = self.alloc_cluster()
            self.cluster_data[n][: len(chunk)] = chunk
            if first is None:
                first = n
            if prev is not None:
                self.fat[prev] = n
            prev = n
        return first  # type: ignore[return-value]

    def _flush_dir(self, dir_cluster: int) -> None:
        entries = b"".join(self.dirs[dir_cluster])
        # Must include at least the current first cluster; grow chain if needed
        cs = SECTOR * SECTORS_PER_CLUSTER
        needed = max(1, (len(entries) + cs - 1) // cs)
        # Existing chain starting at dir_cluster
        chain = [dir_cluster]
        c = dir_cluster
        while self.fat[c] < 0x0FFFFFF8:
            nxt = self.fat[c] & 0x0FFFFFFF
            if nxt < 2:
                break
            chain.append(nxt)
            c = nxt
        while len(chain) < needed:
            n = self.alloc_cluster()
            self.fat[chain[-1]] = n
            chain.append(n)
        padded = entries.ljust(len(chain) * cs, b"\x00")
        for i, cl in enumerate(chain):
            self.cluster_data[cl] = bytearray(padded[i * cs : (i + 1) * cs])

    def _add_entries(self, dir_cluster: int, entries: list[bytes]) -> None:
        self.dirs[dir_cluster].extend(entries)

    def add_dir(self, parent: int, name: str) -> int:
        name11 = short83(name, self.used83[parent])
        child = self.alloc_cluster()
        self.dirs[child] = []
        self.used83[child] = set()
        # . and ..
        self.dirs[child].append(_dir_entry(b".          ", 0x10, child, 0, self.date, self.ftime))
        self.used83[child].add(b".          ")
        parent_cl = 0 if parent == ROOT_CLUSTER else parent
        self.dirs[child].append(_dir_entry(b"..         ", 0x10, parent_cl, 0, self.date, self.ftime))
        self.used83[child].add(b"..         ")
        entries = _lfn_entries(name, name11)
        entries.append(_dir_entry(name11, 0x10, child, 0, self.date, self.ftime))
        self._add_entries(parent, entries)
        return child

    def add_file(self, parent: int, name: str, data: bytes) -> int:
        name11 = short83(name, self.used83[parent])
        first = self.write_chain(data) if data else 0
        entries = _lfn_entries(name, name11)
        entries.append(_dir_entry(name11, 0x20, first, len(data), self.date, self.ftime))
        self._add_entries(parent, entries)
        return first

    def to_bytes(self) -> bytes:
        for cl in list(self.dirs):
            self._flush_dir(cl)
        used_data = max(0, self.next_free - 2)
        free_clusters = self.cluster_count - used_data
        boot = _boot_sector(self.partition_sectors, self.fat_sectors, self.serial, self.label, PARTITION_START)
        fsinfo = _fsinfo(free_clusters, self.next_free)
        fat = bytearray(self.fat_sectors * SECTOR)
        for i, val in enumerate(self.fat):
            if i * 4 + 4 <= len(fat):
                struct.pack_into("<I", fat, i * 4, val & 0xFFFFFFFF)
        fat_offset = PARTITION_START + RESERVED_SECTORS
        data_offset = fat_offset + (NUM_FATS * self.fat_sectors)

        image = bytearray(self.size)
        image[0:SECTOR] = _mbr(self.partition_sectors, PARTITION_START)
        image[PARTITION_START * SECTOR : (PARTITION_START + 1) * SECTOR] = boot
        image[(PARTITION_START + FSINFO_SECTOR) * SECTOR : (PARTITION_START + FSINFO_SECTOR + 1) * SECTOR] = fsinfo
        image[(PARTITION_START + BACKUP_BOOT_SECTOR) * SECTOR : (PARTITION_START + BACKUP_BOOT_SECTOR + 1) * SECTOR] = (
            boot
        )
        image[
            (PARTITION_START + BACKUP_BOOT_SECTOR + FSINFO_SECTOR) * SECTOR : (
                PARTITION_START + BACKUP_BOOT_SECTOR + FSINFO_SECTOR + 1
            )
            * SECTOR
        ] = fsinfo
        for i in range(NUM_FATS):
            start = (fat_offset + i * self.fat_sectors) * SECTOR
            image[start : start + len(fat)] = fat

        def cluster_lba(n: int) -> int:
            return data_offset + (n - 2) * SECTORS_PER_CLUSTER

        for n, blob in self.cluster_data.items():
            lba = cluster_lba(n)
            image[lba * SECTOR : lba * SECTOR + len(blob)] = blob
        return bytes(image)


def default_readme() -> str:
    return (
        "Forensic evidence image (optional / legacy)\r\n"
        "\r\n"
        "Volume label: EVIDENCE\r\n"
        "Reviewed PowerShell collectors live in payloads\\\r\n"
        "Collection output is written only to this volume, under:\r\n"
        "  Evidence\\<ComputerName>_<MM-dd-yyyy_HH-mm-ss>\\<Module>\\\r\n"
        "\r\n"
        "Copy files off this image after a collection. Do not format until copied.\r\n"
        "Authorized forensic use only.\r\n"
    )


PAYLOAD_FILES = [
    "00_forensic_triage_all.ps1",
    "01_bitlocker_keys.ps1",
    "02_system_triage.ps1",
    "03_process_network.ps1",
    "04_browser_paths.ps1",
    "05_usb_pnp_history.ps1",
    "06_crypto_hints.ps1",
    "07_time_skew.ps1",
]


def create_evidence_img(path: Path, size_mb: int = DEFAULT_SIZE_MB, src_dir: Path | None = None) -> dict:
    src_dir = src_dir or (ROOT / "src")
    fs = Fat32Image(size_mb=size_mb, label=LABEL)
    fs.add_file(ROOT_CLUSTER, "README.TXT", default_readme().encode("ascii"))
    payloads = fs.add_dir(ROOT_CLUSTER, "payloads")
    added = {}
    for name in PAYLOAD_FILES:
        data = (src_dir / name).read_bytes()
        # Store with CRLF for Windows PowerShell
        text = data.decode("utf-8")
        data = text.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")
        fs.add_file(payloads, name, data)
        added[name] = len(data)
    raw = fs.to_bytes()
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return {
        "path": str(path),
        "size": fs.size,
        "size_mb": size_mb,
        "label": LABEL,
        "serial": fs.serial,
        "cluster_count": fs.cluster_count,
        "files": added,
    }


def _read_chain(image: bytes, start_cluster: int, fat: list[int], data_offset: int, size: int | None = None) -> bytes:
    out = bytearray()
    c = start_cluster
    seen = set()
    while 2 <= c < 0x0FFFFFF8:
        if c in seen:
            raise RuntimeError("FAT loop")
        seen.add(c)
        lba = data_offset + (c - 2) * SECTORS_PER_CLUSTER
        out.extend(image[lba * SECTOR : (lba + SECTORS_PER_CLUSTER) * SECTOR])
        c = fat[c] & 0x0FFFFFFF
    if size is not None:
        return bytes(out[:size])
    return bytes(out)


def _parse_fat(image: bytes, fat_lba: int, fat_sectors: int) -> list[int]:
    blob = image[fat_lba * SECTOR : (fat_lba + fat_sectors) * SECTOR]
    return [struct.unpack_from("<I", blob, i)[0] for i in range(0, len(blob), 4)]


def _parse_dir(blob: bytes) -> list[tuple[str, int, int, int]]:
    """Return list of (name, attr, cluster, size) using LFN when present."""
    items = []
    lfn_parts: list[str] = []
    for i in range(0, len(blob), 32):
        ent = blob[i : i + 32]
        if not ent or ent[0] == 0x00:
            break
        if ent[0] == 0xE5:
            lfn_parts = []
            continue
        attr = ent[11]
        if attr == 0x0F:
            chars = []
            for off in (1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30):
                ch = struct.unpack_from("<H", ent, off)[0]
                if ch == 0x0000:
                    break
                if ch != 0xFFFF:
                    chars.append(chr(ch))
            # seq 1 is the start of the name; we prepend because entries are stored high-to-low
            seq = ent[0] & 0x1F
            if seq == 1:
                lfn_parts = ["".join(chars)] + lfn_parts if False else ["".join(chars)]
                # We'll collect in a simpler way: accumulate in appearance order then fix
            # Use appearance: first seen is last chunk. Keep a list.
            if not hasattr(_parse_dir, "_cur"):
                _parse_dir._cur = []  # type: ignore[attr-defined]
            if ent[0] & 0x40:
                _parse_dir._cur = ["".join(chars)]  # type: ignore[attr-defined]
            else:
                _parse_dir._cur.append("".join(chars))  # type: ignore[attr-defined]
            continue
        cluster = struct.unpack_from("<H", ent, 26)[0] | (struct.unpack_from("<H", ent, 20)[0] << 16)
        size = struct.unpack_from("<I", ent, 28)[0]
        name11 = ent[0:11]
        short = name11[0:8].decode("ascii", "replace").rstrip() + (
            ("." + name11[8:11].decode("ascii", "replace").rstrip()) if name11[8:11] != b"   " else ""
        )
        long_name = None
        cur = getattr(_parse_dir, "_cur", [])
        if cur:
            # On disk, the last logical LFN chunk (end of the name) appears first.
            long_name = "".join(reversed(cur))
            _parse_dir._cur = []  # type: ignore[attr-defined]
        items.append((long_name or short, attr, cluster, size))
    return items


def extract_tree(path: Path) -> dict[str, bytes]:
    data = Path(path).read_bytes()
    start = struct.unpack_from("<I", data, 0x1C6)[0]
    boot = data[start * SECTOR : (start + 1) * SECTOR]
    reserved = struct.unpack_from("<H", boot, 0x0E)[0]
    fat_sectors = struct.unpack_from("<I", boot, 0x24)[0]
    root_cluster = struct.unpack_from("<I", boot, 0x2C)[0]
    fat_lba = start + reserved
    data_lba = fat_lba + NUM_FATS * fat_sectors
    fat = _parse_fat(data, fat_lba, fat_sectors)
    out: dict[str, bytes] = {}

    def walk(cluster: int, prefix: str) -> None:
        blob = _read_chain(data, cluster, fat, data_lba)
        for name, attr, cl, size in _parse_dir(blob):
            if name in (".", ".."):
                continue
            rel = f"{prefix}/{name}" if prefix else name
            if attr & 0x08 and attr & 0x10 == 0 and attr != 0x0F:
                # volume label
                continue
            if attr & 0x10:
                walk(cl, rel)
            else:
                out[rel] = _read_chain(data, cl, fat, data_lba, size)

    walk(root_cluster, "")
    return out


def verify_image(path: Path, src_dir: Path | None = None) -> None:
    src_dir = src_dir or (ROOT / "src")
    data = Path(path).read_bytes()
    assert data[0x1FE:0x200] == b"\x55\xaa", "MBR signature missing"
    assert data[0x1C2] == 0x0C
    start = struct.unpack_from("<I", data, 0x1C6)[0]
    assert start == PARTITION_START
    boot = data[start * SECTOR : (start + 1) * SECTOR]
    assert boot[0x1FE:0x200] == b"\x55\xaa"
    assert boot[0x52:0x5A] == b"FAT32   "
    assert boot[0x47:0x52] == _pad_label(LABEL)
    tree = extract_tree(path)
    names = set(tree)
    assert "README.TXT" in names or any(n.upper() == "README.TXT" for n in names), names
    for ps in PAYLOAD_FILES:
        key = f"payloads/{ps}"
        # LFN parse should produce this
        matches = [n for n in tree if n.replace("\\", "/") == key or n.endswith(ps)]
        assert matches, f"missing {key} in {list(tree)}"
        raw = tree[matches[0]]
        expected = (src_dir / ps).read_text().replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")
        assert raw == expected, f"{ps} content mismatch ({len(raw)} vs {len(expected)})"


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Optional/legacy: create an MBR + FAT32 image labeled EVIDENCE.")
    parser.add_argument(
        "dest",
        nargs="?",
        type=Path,
        default=ROOT / "evidence.img",
        help="Output image path (default: evidence.img next to this script)",
    )
    parser.add_argument(
        "--size-mb",
        type=int,
        default=DEFAULT_SIZE_MB,
        help=f"Image size in MiB (default: {DEFAULT_SIZE_MB})",
    )
    args = parser.parse_args()
    if args.size_mb < 2:
        parser.error("--size-mb must be at least 2")
    dest = args.dest
    info = create_evidence_img(dest, size_mb=args.size_mb)
    verify_image(dest)
    print("Created", info["path"])
    for k, v in info.items():
        if k not in ("path", "files"):
            print(f"  {k}: {v}")
    for name, size in info["files"].items():
        print(f"  payloads/{name}: {size} bytes")
    print("Verified MBR + FAT32 + label EVIDENCE + payload scripts")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
