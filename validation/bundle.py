"""Assemble and verify the portable candidate using explicit input lists only."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from release import summarize
from standalone import KINDS, verify_demo

ROOT = Path(__file__).resolve().parents[1]
SUMS = "SHA256SUMS.txt"
ARCHIVE = "Nexora-Portable.zip"
DOCUMENTS = (
    "README PLAN STATUS DECISIONS TEST_REPORT KNOWN_LIMITATIONS RELEASE_CHECKLIST BENCHMARKS"
).split()
GUIDES = (
    "ARCHITECTURE BEZPIECZENSTWO_PL BUILD COMPATIBILITY GUIDE_EN IMPORT_PL "
    "INSTRUKCJA_PL INTERNET_PL KSC_PL LICENCJE_PL ODZYSKIWANIE_PL PAKIETY_PL "
    "POMIAR_PL SOURCES SPEC_PL VPN_PL"
).split()
RESULTS = ("sdk", "receipts", "performance", "endurance", "validation")
SHEETS = ("REQ", "RTR", "WAN")
NOTICE_FILES = ("SBOM.cdx.json", "THIRD_PARTY_NOTICES.txt")
LICENSE_FILE = re.compile(r"LICENSES/[0-9a-f]{64}\.txt")
PRIVATE = re.compile(
    rb"[a-z]:[\\/]+(?:users[\\/]|NexoraBuild-)|github[_]pat_[A-Za-z0-9_]{15,}|"
    rb"gh[pousr]_[A-Za-z0-9]{24,}|-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----",
    re.I,
)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(content):
    return hashlib.sha256(content).hexdigest()


def read(path):
    require(path.is_file() and not path.is_symlink(), f"Not a regular input: {path.name}")
    return path.read_bytes()


def safe(name):
    parts = PurePosixPath(name).parts
    require(parts and name == "/".join(parts) and len(name) < 220, f"Unsafe path: {name}")
    for part in parts:
        require(re.fullmatch(r"[a-zA-Z0-9_-]+(?:[.][a-zA-Z0-9_-]+)*", part), "Unsafe path")
        require(not re.fullmatch("(?i)(aux|prn|con|nul|com[0-9]|lpt[0-9])", part.split(".")[0]),
                "Windows reserved filename")


def verify_words(content, name):
    require(not PRIVATE.search(content), f"Private string in {name}")
    if b"\x00" in content:
        require(not PRIVATE.search(content.replace(b"\x00", b"")), f"Wide private string in {name}")


def verify_links(content, names):
    for name in sorted(n for n in names if n.endswith(".md")):
        text = content[name].decode("utf-8-sig")
        for href in re.findall(r"\[[^\]\n]*\]\(([^)\n]+)\)", text):
            path = href.split("#")[0]
            if not path or re.match("https?://", path):
                continue
            resolved = list(PurePosixPath(name).parent.parts)
            for part in path.split("/"):
                if part == "..":
                    require(resolved, f"Link outside bundle in {name}")
                    resolved.pop()
                elif part != ".":
                    resolved.append(part)
            require("/".join(resolved) in names, f"Broken link from {name}: {path}")


def licenses(build, build_record, binary_record):
    legal = build / "Legal"
    embedded = build / "Test" / "Embedded"
    files = {f.relative_to(legal).as_posix(): f for f in legal.rglob("*") if f.is_file()}
    other = {f.relative_to(embedded).as_posix() for f in embedded.rglob("*") if f.is_file()}
    require(set(files) == other and len(files) == binary_record["noticeFiles"], "Notice list mismatch")
    require(len(files) == build_record["disclosures"]["Texts"] + 2, "License text count")
    for name, file in files.items():
        data = read(file)
        if name not in NOTICE_FILES:
            require(LICENSE_FILE.fullmatch(name) and file.stem == digest(data), "License name mismatch")
        require(data == read(embedded / name), "Notice differs from embedded file")
    for name, field in zip(NOTICE_FILES, ("SBOM", "Notices"), strict=True):
        expected = build_record["disclosures"][field].lower()
        require(digest(read(files[name])) == expected, f"Changed {name}")
    return files


def materials(build, books):
    record = json.loads(read(build / "build.json"))
    test = json.loads(read(build / "Test/binary.json"))
    executable = build / "Nexora.exe"
    sha = digest(read(executable))
    require(sha == record["sha256"].lower() == test["sha256"].lower(), "Unverified executable")
    require(record["backend"] == test["renderer"] == "dx12", "Expected D3D12")
    require(record["target"] == "x86_64-pc-windows-msvc", "Unexpected target")
    require(record["sourceChecks"] and test["matchingNotices"], "Source or licence checks missing")
    require(test["version"] == record["version"] == test["runtime"]["version"], "Version mismatch")
    require(record["signature"] == test["signature"], "Signature record mismatch")
    sources = {"Nexora.exe": executable, **licenses(build, record, test)}
    demo = books / "DEMO-PV-05.nexora"
    sources["DEMO/DEMO-PV-05.nexora"] = demo
    sources["DEMO/DEMO-Rejestr.xlsx"] = books / "DEMO-Rejestr.xlsx"
    reports = {code: books / code / "document.pdf" for code in sorted(KINDS)}
    checks = verify_demo(demo, reports)
    for code, path in reports.items():
        sources[f"DEMO/DEMO-{code}.pdf"] = path
    for code in SHEETS:
        sources[f"DEMO/DEMO-{code}.xlsx"] = books / code / "document.xlsx"
    return record, sources, checks


def check_docs(documentation, binary):
    result = {key: json.loads(read(documentation[f"validation/results/{key}.json"])) for key in RESULTS}
    require(result["validation"].get("status") != "CHECKPOINT_ONLY", "Incomplete acceptance results")
    require(result["sdk"]["exe"].lower() == binary, "Different SDK build")
    require(result["receipts"]["binary_sha256"].lower() == binary, "Different GUI build")
    require(result["validation"]["binary_sha256"].lower() == binary, "Different acceptance build")
    require(result["endurance"]["exe"].lower() == binary, "Different endurance build")
    require(result["endurance"]["multihour"] is True, "Missing multi-hour validation")
    trials = result["performance"]
    for mode in ("dx12", "igpu"):
        require(trials["config"]["binaries"][mode]["sha256"] == binary, "Different benchmark build")
        runs = [sample["run"] for sample in trials["raw"] if sample["run"]["renderer"] == mode]
        require(len(runs) == trials["config"]["trials"] * len(trials["config"]["counts"]) > 0,
                "Incomplete benchmark")
        require(all(run["sha256"] == binary for run in runs), "Benchmark binary mismatch")
    receipts = result["receipts"]
    rows = [r for s in receipts["suites"].values() for r in s["runs"]]
    require(len({r["log_sha256"] for r in rows}) == len(rows), "Repeated GUI result")
    require(summarize(rows) == receipts["totals"], "GUI totals mismatch")
    for key in ("runs", "screens"):
        require(receipts["totals"][key] == result["validation"]["visual"][key], "GUI sample count")
    for name in ("RELEASE_CHECKLIST.md", "TEST_REPORT.md", "BENCHMARKS.md"):
        require(binary in read(documentation[name]).decode("utf-8-sig").lower(), f"Missing checksum: {name}")


def documents():
    paths = [f"{s}.md" for s in DOCUMENTS]
    paths.extend(f"docs/{s}.md" for s in GUIDES)
    paths.extend(f"validation/results/{s}.json" for s in RESULTS)
    paths.extend(("assets/fields.tsv", "assets/controls.tsv"))
    return {path: ROOT / path for path in paths}


def preflight(files):
    require(len({name.casefold() for name in files}) == len(files), "Duplicate filenames")
    for name, data in files.items():
        safe(name)
        verify_words(data, name)
    verify_links(files, files.keys())


def release_state(record):
    signed = record["signature"] == "Valid"
    label = "Authenticode" if signed else "Niepodpisany / Unsigned"
    return (
        f"Nexora Portable {record['version']}  |  Windows x64  |  D3D12\n"
        "Kandydat do odbioru. Brak dopuszczenia produkcyjnego.\n"
        "Release candidate. Production acceptance is blocked.\n\n"
        "PL  docs/INSTRUKCJA_PL.md\nEN  docs/GUIDE_EN.md\n"
        "DEMO  DEMO/DEMO-PV-05.nexora\n"
        "Status  RELEASE_CHECKLIST.md  |  KNOWN_LIMITATIONS.md\n"
        "Tests  TEST_REPORT.md  |  BENCHMARKS.md\n\n"
        f"Nexora.exe  {label}\nSHA-256  {record['sha256'].lower()}\n"
    ).encode("utf-8")


def manifest(files):
    return "".join(f"{digest(files[key])}  {key}\n" for key in sorted(files)).encode("ascii")


def archive(destination, files):
    with ZipFile(destination, "x", ZIP_DEFLATED, compresslevel=7) as package:
        for name in sorted(files):
            header = ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            header.external_attr = (stat.S_IFREG | 0o644) << 16
            header.create_system = 3
            package.writestr(header, files[name], compress_type=ZIP_DEFLATED, compresslevel=7)


def verify_zip(path, files):
    with ZipFile(path) as package:
        require(package.namelist() == sorted(files), "ZIP list mismatch")
        for item in package.infolist():
            safe(item.filename)
            data = files[item.filename]
            require(item.file_size == len(data), "Member size mismatch")
            require(stat.S_ISREG(item.external_attr >> 16), "Unexpected ZIP entry type")
            require(package.read(item) == data, f"ZIP mismatch for {item.filename}")


def assemble(build, books, target, verify_only=False):
    record, sources, checks = materials(build, books)
    source_sha = record["sha256"].lower()
    docs = documents()
    check_docs(docs, source_sha)
    data = {n: read(f) for n, f in {**sources, **docs}.items()}
    require(digest(data["Nexora.exe"]) == source_sha, "Binary changed during packaging")
    acceptance = json.loads(data["validation/results/validation.json"])
    reports = acceptance["reports"]
    require(checks == {key: reports[key] for key in checks}, "DEMO contents differ from the tested copy")
    require(set(reports["templates"]) == KINDS, "Incomplete report set")
    for code, report in reports["templates"].items():
        require(digest(data[f"DEMO/DEMO-{code}.pdf"]) == report["pdf"], "Untested PDF")
    require(digest(data["DEMO/DEMO-Rejestr.xlsx"]) == reports["spreadsheet_sha256"], "Untested workbook")
    data["STATUS_WYDANIA.txt"] = release_state(record)
    preflight(data)
    packed = {**data, SUMS: manifest(data)}
    if not verify_only:
        target.mkdir(parents=True, exist_ok=False)
        for key in sorted(data):
            file = target / key
            file.parent.mkdir(exist_ok=True, parents=True)
            with file.open("xb") as out:
                out.write(data[key])
        archive(target / ARCHIVE, packed)
    verify_zip(target / ARCHIVE, packed)
    data[ARCHIVE] = read(target / ARCHIVE)
    data[SUMS] = manifest(data)
    if not verify_only:
        with (target / SUMS).open("xb") as sums:
            sums.write(data[SUMS])
    require(set(data) == {p.relative_to(target).as_posix() for p in target.rglob("*") if p.is_file()},
            "Unexpected files in output")
    for name in sorted(data):
        require(read(target / name) == data[name], f"Output changed: {name}")
    return dict(binary_sha256=source_sha, zip_sha256=digest(data[ARCHIVE]), members=len(packed),
                zip_bytes=len(data[ARCHIVE]), demo=checks, status="candidate")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("books", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("Run acceptance checks without -O")
    print(json.dumps(assemble(args.build, args.books, args.output, args.verify_only)))


if __name__ == "__main__":
    main()
