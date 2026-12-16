"""Read the candidate's LLVM import listing against x64 SDK libraries, without loading DLLs."""
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import zipfile


def imports(tool, path):
    listing = subprocess.check_output([tool, "--coff-imports", path]).decode("utf-8")
    assert "Format: COFF-x86-64" in listing and "DelayImport" not in listing
    found = set()
    for chunk in listing.split("Import {")[1:]:
        dll = re.search(r"Name: (.*?)\r?\n", chunk).group(1).lower()
        for row in chunk.splitlines():
            if "Symbol:" in row:
                name = row.split(": ", 1)[1].split(" (")[0].strip()
                assert name and name != "(0)"
                found.add((dll, name))
    assert found and ("kernel32.dll", "VirtualLock") in found
    return found


def symbols(data):
    assert data.startswith(b"!<arch>\n")
    pos = 8
    while pos < len(data):
        assert data[pos+58:pos+60] == b"\x60\n"
        length = int(data[pos+48:pos+58])
        pos += 60
        block = data[pos:pos+length]
        pos += length + (length & 1)
        if block[:4] != b"\0\0\xff\xff" or len(block) < 20:
            continue
        version, machine = struct.unpack_from("<HH", block, 4)
        if version != 0 or machine != 0x8664:
            continue
        strings = block[20:].split(b"\0")
        kind = (struct.unpack_from("<H", block, 18)[0] >> 2) & 7
        name = strings[2] if kind == 4 else strings[0]
        if kind in (2, 3) and name[:1] in (b"?", b"@", b"_"):
            name = name[1:]
        if kind == 3:
            name = name.split(b"@")[0]
        yield (strings[1].decode("ascii").lower(), name.decode("ascii")), bool(kind)


def validate(file, required):
    pairs = set()
    ordinals = set()
    wanted = {name for _, name in required}
    count = 0
    with zipfile.ZipFile(file) as package:
        for lib in package.namelist():
            if not lib.lower().endswith(".lib") or not lib.lower().startswith(("c/um/x64/", "c/ucrt/x64/")):
                continue
            count += 1
            for pair, named in symbols(package.read(lib)):
                if pair[1] in wanted:
                    (pairs if named else ordinals).add(pair)
    matched = required & pairs
    by_ordinal = sorted((required - matched) & ordinals)
    by_name = {s for _, s in pairs | ordinals}
    remaining = required - matched - ordinals
    aliases = sorted(required_pair for required_pair in remaining if required_pair[1] in by_name)
    gaps = sorted(required_pair for required_pair in remaining if required_pair[1] not in by_name)
    assert len(matched)+len(aliases)+len(gaps)+len(by_ordinal) == len(required)
    return dict(package=file.name, sha256=hashlib.sha256(file.read_bytes()).hexdigest(),
                libraries=count, exact=len(matched), ordinal_only=by_ordinal, different_library=aliases, unresolved=gaps)


if __name__ == "__main__":
    exe, llvm, out, *sdks = [Path(p) for p in sys.argv[1:]]
    required = imports(llvm, exe)
    rows = [validate(f, required) for f in sdks]
    assert len(rows) >= 2
    for row in rows:
        print(row["package"], row["libraries"], row["exact"], len(row["ordinal_only"]), len(row["different_library"]), len(row["unresolved"]))
    detail = dict(exe=hashlib.sha256(exe.read_bytes()).hexdigest(), imports=len(required),
                  libraries=len(set(dll for dll, _ in required)), sdk=rows)
    with out.open("x", encoding="utf-8") as file:
        json.dump(detail, file, indent=2)
