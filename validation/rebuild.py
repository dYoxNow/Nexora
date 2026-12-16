"""Compare two unsigned Nexora builds, accounting for the linker's build identifiers only."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
from typing import NamedTuple

from release import require, sha


class Section(NamedTuple):
    name: str
    offset: int
    length: int
    virtual_size: int


def sections(image):
    require(image[:2] == b"MZ", "Missing DOS header")
    pe, = struct.unpack_from("<I", image, 0x3C)
    require(image[pe:pe + 4] == b"PE\0\0", "Missing PE header")
    machine, count = struct.unpack_from("<HH", image, pe + 4)
    require(machine == 0x8664 and 0 < count <= 96, "Unexpected machine or section count")
    size, = struct.unpack_from("<H", image, pe + 20)
    start = pe + 24 + size
    end = start + 40 * count
    items = {}
    for i in range(count):
        raw, virtual, _, length, offset = struct.unpack_from("<8sIIII", image, start + 40 * i)
        name = raw.rstrip(b"\0").decode("ascii")
        require(name and name not in items, "Duplicate or empty section")
        require(end <= offset <= offset + length <= len(image), "Overlapping or truncated section")
        items[name] = Section(name, offset, length, virtual)
        end = offset + length
    require({".text", ".rdata", ".rsrc", ".buildid"} <= items.keys(), "Missing required sections")
    return pe, items


def identifiers(image, pe, section):
    """Recognize the two lld-link debug entries and the CodeView signature before comparing metadata."""
    stamp = image[pe + 8:pe + 12]
    require(section.length >= section.virtual_size == 91, "Unexpected debug data length")
    off = section.offset
    debug = image[off:off + section.virtual_size]
    require(debug[4:8] == debug[32:36] == stamp, "Timestamp fields disagree")
    codeview, = struct.unpack_from("<I", debug, 12)
    reproducible, = struct.unpack_from("<I", debug, 40)
    require((codeview, reproducible) == (2, 16), "Unexpected debug directory")
    require(debug[56:60] == b"RSDS" and debug[68:76] == b"LLD PDB.", "Unknown CodeView record")
    require(debug[80:] == b"Nexora.pdb\0", "Unexpected debug filename")
    return [(pe + 8, 4), (off + 4, 4), (off + 32, 4), (off + 60, 8)]


def compare(first, second):
    require(len(first) == len(second), "Different EXE lengths")
    pe, layout = sections(first)
    require((pe, layout) == sections(second), "Different PE layouts")
    fields = identifiers(first, pe, layout[".buildid"])
    require(fields == identifiers(second, pe, layout[".buildid"]), "Different build ID layouts")
    left, right = memoryview(first), memoryview(second)
    start = changed = 0
    for offset, length in fields:
        require(left[start:offset] == right[start:offset], f"Unexpected changes in [{start}, {offset})")
        start = offset + length
        changed += sum(a != b for a, b in zip(left[offset:start], right[offset:start]))
    require(left[start:] == right[start:], f"Unexpected changes after byte {start}")
    hashes = {s.name: sha256(left[s.offset:s.offset + s.length]).hexdigest()
              for s in layout.values() if s.name != ".buildid"}
    return dict(bytes=len(first), changed_bytes=changed, bit_identical=first == second,
                allowed_ranges=fields, identical_section_sha256=hashes,
                binary_sha256=sha256(first).hexdigest(), rebuilt_sha256=sha256(second).hexdigest())


def notice_hashes(root):
    folder = root / "Legal"
    files = {f.relative_to(folder).as_posix(): sha(f) for f in folder.rglob("*") if f.is_file()}
    require({"SBOM.cdx.json", "THIRD_PARTY_NOTICES.txt"} <= files.keys(), "Missing notices")
    return files


def verify(candidate, rebuild, revision):
    require(re.fullmatch(r"[a-f0-9]{40}", revision), "Expected a full Git commit ID")
    builds = [json.loads((root / "build.json").read_bytes()) for root in (candidate, rebuild)]
    for data in builds:
        require(data["sourceChecks"] and data["signature"] == "NotSigned", "Invalid build provenance")
    for key in ("rustc", "cargo", "version", "target", "backend", "llvmMinGW", "cargoArgs", "disclosures"):
        require(builds[0][key] == builds[1][key], f"Different build inputs for {key}")
    notices = notice_hashes(candidate)
    require(notices == notice_hashes(rebuild), "Notices or licenses differ")
    report = compare(*[(root / "Nexora.exe").read_bytes() for root in (candidate, rebuild)])
    require([report["binary_sha256"], report["rebuilt_sha256"]] == [b["sha256"] for b in builds],
            "Executable does not match the build manifest")
    return dict(source_revision=revision, legal_files=len(notices), sbom=notices["SBOM.cdx.json"],
                notices=notices["THIRD_PARTY_NOTICES.txt"], **report)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("rebuild", type=Path)
    parser.add_argument("revision")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    result = verify(args.candidate, args.rebuild, args.revision)
    with args.output.open("x", encoding="utf-8", newline="\n") as out:
        json.dump(result, out, indent=2)
        out.write("\n")
    print("Matching code, resources and notices. Bytes changed in linker IDs:", result["changed_bytes"])
