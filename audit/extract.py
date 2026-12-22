import csv
import hashlib
import io
import re
import stat
import struct
import zlib
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "audit"
SOURCE = ROOT / "service_firmware"
ELF = b"\x7fELF\x01\x01\x01"
RECORD = b"\xff\xaa\x00\xc7"
ROMFS = b"\x45\x3d\xcd\x28"
INODE = struct.Struct("<HHHHII")
UIMAGE = struct.Struct(">7I4B32s")


def uimage(image, name):
    magic, header_crc, _, size, load, entry, data_crc, _, arch, kind, compression, _ = UIMAGE.unpack_from(image)
    payload = image[64:]
    header = image[:4] + bytes(4) + image[8:64]
    if (magic != 0x27051956 or len(payload) != size or
            zlib.crc32(header) != header_crc or zlib.crc32(payload) != data_crc):
        raise ValueError(f"{name}: invalid uImage header or checksum")
    return payload, load, entry, arch, kind, compression


def arm_elf(data, load, entry):
    strings = b"\0.text\0.shstrtab\0"
    text_offset = 0x1000 + (load & 0xFFF)
    strings_offset = text_offset + len(data)
    sections_offset = (strings_offset + len(strings) + 3) & ~3
    ident = ELF.ljust(16, b"\0")
    header = ident + struct.pack(
        "<HHIIIIIHHHHHH", 2, 40, 1, entry, 52, sections_offset, 0x05000000,
        52, 32, 1, 40, 3, 2,
    )
    segment = struct.pack("<8I", 1, text_offset, load, load, len(data), len(data), 5, 0x1000)
    text = struct.pack("<10I", 1, 1, 6, load, text_offset, len(data), 0, 0, 4, 0)
    names = struct.pack("<10I", 7, 3, 0, 0, strings_offset, len(strings), 0, 0, 1, 0)
    return ((header + segment).ljust(text_offset, b"\0") + data + strings).ljust(
        sections_offset, b"\0"
    ) + bytes(40) + text + names


def source_manifest(source):
    paths = [source / "section_flasher.bin", source / "section_main.bin"]
    inner = source / "main" / "00_FFAA00CB.bin"
    if inner.is_file():
        paths.append(inner)
    rows = []
    for path in paths:
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        rows.append((path.relative_to(source).as_posix(), path.stat().st_size, digest))
    return rows


def extract(SOURCE=SOURCE, OUTPUT=OUTPUT, inputs=None):
    OUTPUT.mkdir(parents=True, exist_ok=True)
    images = OUTPUT / "images"
    binaries = OUTPUT / "elf"
    images.mkdir(exist_ok=True)
    binaries.mkdir(exist_ok=True)
    raw_elf = OUTPUT / "raw-elf"
    raw_elf.mkdir(exist_ok=True)
    inputs = source_manifest(SOURCE) if inputs is None else inputs
    records = []
    files = []
    modules = []
    seen = {}
    boot = []
    portable = []
    portable_files = set()

    def portable_code(data, origin, name, depth=0):
        if data[:3] in (b"FWS", b"CWS", b"ZWS") and name.lower().endswith(".swf"):
            kind = "swf"
        elif name.lower().endswith((".jar", ".zip")) and data[:4] == b"PK\x03\x04":
            kind = "jvm"
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                entries = archive.infolist()
                if depth < 3:
                    for item in entries:
                        if item.filename.lower().endswith((".jar", ".zip", ".swf")) and item.file_size <= 64 << 20:
                            portable_code(archive.read(item), f"{origin}!/{item.filename}",
                                          item.filename.rsplit("/", 1)[-1], depth + 1)
                if not any(item.filename.endswith(".class") and not item.filename.startswith("META-INF/")
                           for item in entries):
                    return
        else:
            return
        digest = hashlib.sha256(data).hexdigest()
        safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", name)
        path = OUTPUT / kind / f"{digest[:16]}_{safe_name}"
        if digest not in portable_files:
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(data)
            portable_files.add(digest)
        else:
            path = next(path.parent.glob(f"{digest[:16]}_*"))
        portable.append((origin, kind, path.relative_to(OUTPUT).as_posix(), len(data), digest))

    def raw_module(name, data, load, entry, address_source):
        (raw_elf / f"{name}.elf").write_bytes(arm_elf(data, load, entry))
        boot.append((name, len(data), f"0x{load:08x}", f"0x{entry:08x}", address_source))

    def module(data, origin, name):
        if not data.startswith(ELF) or len(data) < 52:
            return ""
        kind, machine, version, entry = struct.unpack_from("<HHII", data, 16)
        if machine != 40 or version != 1 or kind not in (1, 2, 3):
            return ""
        digest = hashlib.sha256(data).hexdigest()
        if digest not in seen:
            safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", name)[:80]
            target = f"{digest[:16]}_{safe_name}.elf"
            destination = binaries / target
            if not destination.is_file() or destination.read_bytes() != data:
                destination.write_bytes(data)
            seen[digest] = target
        modules.append((origin, seen[digest], kind, f"0x{entry:08x}", len(data), digest))
        return seen[digest]

    def filesystem(image, section):
        view = memoryview(image)

        def walk(directory, length, offset, ancestors):
            end = offset + length
            if offset in ancestors or end > len(view):
                raise ValueError(f"{section}:{directory}: invalid directory bounds")
            while offset < end:
                mode, uid, gid, words, size, data_words = INODE.unpack_from(view, offset)
                name_start = offset + INODE.size
                offset = name_start + words * 4
                name = bytes(view[name_start:offset]).rstrip(b"\0").decode("utf-8", "replace")
                if offset > end or not name or "/" in name or name in (".", ".."):
                    raise ValueError(f"{section}:{directory}: invalid directory entry")
                path = f"{directory}/{name}"
                data_offset = data_words * 4
                target = ""
                file_type = "special"
                if stat.S_ISDIR(mode):
                    file_type = "directory"
                    if size:
                        walk(path, size, data_offset, ancestors | {end - length})
                elif stat.S_ISREG(mode) or stat.S_ISLNK(mode):
                    file_type = "file" if stat.S_ISREG(mode) else "symlink"
                    if size:
                        count = (size + 4095) // 4096
                        ends = struct.unpack_from(f"<{count}I", view, data_offset)
                        start = data_offset + 4 * count
                        content = bytearray()
                        for index, stop in enumerate(ends):
                            expected = min(4096, size - index * 4096)
                            if not start <= stop <= len(view):
                                raise ValueError(f"{section}:{path}: invalid block bounds")
                            block = zlib.decompress(view[start:stop]) if stop != start else bytes(expected)
                            if len(block) != expected:
                                raise ValueError(f"{section}:{path}: invalid block size")
                            content.extend(block)
                            start = stop
                        target = module(content, f"{section}:{path}", name)
                        portable_code(content, f"{section}:{path}", name)
                        if section == "02" and directory == "/boot":
                            if name in ("uImage", "uInitramfs"):
                                (images / name).write_bytes(content)
                            elif content.startswith(bytes.fromhex("27 05 19 56")):
                                payload, load, entry, arch, kind, compression = uimage(content, name)
                                if (arch, kind, compression) == (2, 1, 1):
                                    raw_module(name, zlib.decompress(payload, 31), load, entry, "uImage")
                                elif name == "main.img" and (kind, compression) == (6, 0):
                                    script_size, terminator = struct.unpack_from(">II", payload)
                                    if terminator or script_size != len(payload) - 8:
                                        raise ValueError(f"{name}: invalid script length")
                                    (images / "u-boot-main.txt").write_bytes(payload[8:])
                            elif name == "gn_bspi.bin":
                                vector = struct.unpack_from("<I", content, 0x20)[0]
                                raw_module(name, content, vector & 0xFFFF0000, vector & 0xFFFF0000, "vector table")
                            elif name in ("upc_proc0.text.bin", "upc_proc1.text.bin"):
                                raw_module(name, content, 0, 0, "relative vector table, assumed base")
                files.append((section, path, file_type, f"{mode:o}", size, f"0x{data_offset:x}", target))

        mode, _, _, _, length, words = INODE.unpack_from(view, 64)
        if not stat.S_ISDIR(mode):
            raise ValueError(f"{section}: missing root directory")
        walk("", length, words * 4, set())

    flasher = (SOURCE / "section_flasher.bin").read_bytes()
    if not module(flasher, "section_flasher.bin:0x0", "flasher"):
        raise ValueError("section_flasher.bin: expected a 32-bit ARM ELF")
    wrapped = (SOURCE / "section_main.bin").read_bytes()
    if len(wrapped) < 16 or wrapped[:4] != b"|BIN" or wrapped[8:12] != b"\xff\xaa\x00\xcb":
        raise ValueError("section_main.bin: unsupported wrapper")
    main = wrapped[16:]
    inner = SOURCE / "main" / "00_FFAA00CB.bin"
    if inner.is_file() and inner.read_bytes() != main:
        raise ValueError("main payload differs from section_main.bin at offset 0x10")
    del wrapped
    offset = main.index(RECORD)
    while main[offset:offset + 4] == RECORD:
        _, number, length = struct.unpack_from(">III", main, offset)
        start = offset + 12
        end = start + length
        if end > len(main):
            raise ValueError(f"truncated section {number:02x}")
        payload = main[start:end]
        kind = "data"
        if payload.startswith(ROMFS) and payload[16:32] == b"Compressed ROMFS":
            kind = "romfs"
            filesystem(payload, f"{number:02x}")
        elif number == 1:
            kind = "bootloader"
            pos = payload.index(ELF)
            phoff, shoff = struct.unpack_from("<II", payload, pos + 28)
            phsize, phcount, entsize, count = struct.unpack_from("<HHHH", payload, pos + 42)
            size = max(52, phoff + phsize * phcount, shoff + entsize * count)
            if size > len(payload) - pos or (phcount and phsize != 32) or (count and entsize != 40):
                raise ValueError("bootloader: invalid ELF tables")
            for index in range(phcount):
                header = struct.unpack_from("<8I", payload, pos + phoff + index * phsize)
                if header[4]:
                    size = max(size, header[1] + header[4])
            for index in range(count):
                header = struct.unpack_from("<10I", payload, pos + shoff + index * entsize)
                section_type, file_offset, file_size = header[1], header[4], header[5]
                if section_type != 8:
                    size = max(size, file_offset + file_size)
            if pos + size > len(payload):
                raise ValueError("bootloader: ELF sections extend beyond the record")
            if not module(payload[pos:pos + size], f"00_FFAA00CB.bin:0x{start + pos:x}", "bootloader"):
                raise ValueError("bootloader: expected a 32-bit ARM ELF")
        elif number == 0:
            kind = "notices"
        records.append((f"{number:02x}", f"0x{offset:x}", f"0x{start:x}", length, kind))
        offset = end
    if main[offset:] != bytes.fromhex("ff aa 00 db 00 00 00 00"):
        raise ValueError(f"unexpected main trailer at 0x{offset:x}")
    if not any(record[-1] == "romfs" for record in records):
        raise ValueError("No compatible compressed ROMFS sections found")

    if (images / "uImage").is_file():
        zimage, load, entry, *_ = uimage((images / "uImage").read_bytes(), "uImage")
        (images / "kernel.zImage").write_bytes(zimage)
        for match in re.finditer(rb"\x1f\x8b\x08", zimage):
            try:
                kernel = zlib.decompress(zimage[match.start():], 31)
            except zlib.error:
                continue
            if b"Linux version " in kernel:
                (images / "kernel.Image").write_bytes(kernel)
                raw_module("zImage-startup", zimage[:match.start()], load, entry, "uImage")
                break
        else:
            raise ValueError("uImage: Linux kernel payload not found")

    initramfs = []
    if (images / "uInitramfs").is_file():
        archive = zlib.decompress(uimage((images / "uInitramfs").read_bytes(), "uInitramfs")[0], 31)
        (images / "initramfs.cpio").write_bytes(archive)
        offset = 0
        while archive[offset:offset + 6] in (b"070701", b"070702"):
            fields = [int(archive[i:i + 8], 16) for i in range(offset + 6, offset + 110, 8)]
            mode, size, name_size = fields[1], fields[6], fields[11]
            start = offset + 110
            if not name_size or start + name_size > len(archive) or archive[start + name_size - 1] != 0:
                raise ValueError("initramfs: invalid newc filename")
            name = archive[start:start + name_size - 1].decode("utf-8", "replace")
            if name == "TRAILER!!!":
                break
            start = (start + name_size + 3) & ~3
            content = archive[start:start + size]
            if len(content) != size:
                raise ValueError(f"initramfs:{name}: truncated entry")
            target = module(content, f"initramfs:{name}", name.rsplit("/", 1)[-1]) if stat.S_ISREG(mode) else ""
            if stat.S_ISREG(mode):
                portable_code(content, f"initramfs:{name}", name.rsplit("/", 1)[-1])
            initramfs.append((name, f"{mode:o}", size, f"0x{start:x}", target))
            offset = (start + size + 3) & ~3
        else:
            raise ValueError("initramfs: missing newc trailer")

    tables = [
        ("inputs", ("path", "size", "sha256"), inputs),
        ("sections", ("id", "header_offset", "payload_offset", "size", "type"), records),
        ("romfs", ("section", "path", "type", "mode", "size", "data_offset", "elf"), files),
        ("modules", ("origin", "elf", "elf_type", "entry", "size", "sha256"), modules),
        ("initramfs", ("path", "mode", "size", "data_offset", "elf"), initramfs),
        ("boot", ("image", "size", "load", "entry", "address_source"), boot),
        ("portable", ("origin", "type", "file", "size", "sha256"), portable),
    ]
    for name, header, rows in tables:
        with (OUTPUT / f"{name}.csv").open("w", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            writer.writerow(header)
            writer.writerows(rows)
    print(f"{len(records)} sections, {len(files)} ROMFS entries, {len(modules)} ELF occurrences, "
          f"{len(seen)} unique ARM ELFs")


if __name__ == "__main__":
    extract()
