"""Inspect the offline EXE replay, including SQLite blocks, PDF text and XLSX entries."""
import csv
import json
import sys
import zlib
from pathlib import Path
from zipfile import ZipFile
from pypdf import PdfReader
from portable import read, sha
from profiles import receipts, enabled
from editions import review

FORBIDDEN = [
    "10.77.66.55", "fe80::cafe", "2001:db8:321::55", "2001:db8:0321:0:0:0:0:55",
    "10.77.66.44", "10.77.66.45", "10.77.66.222", "10.77.66.33",
    *[f"DEMO-GUID-{c}" for c in "BDE"], *[f"Interfejs {c} DEMO" for c in "BDE"],
    *[f"02:11:22:33:44:{c}{c}" for c in "BCDE"],
]
ENCODED = [value.lower().encode(codec) for value in FORBIDDEN for codec in ("ascii", "utf-16le", "utf-16be")]


def clean(data, where):
    value = data.lower()
    assert not any(pattern in value for pattern in ENCODED), where


def scan(directory):
    total = 0
    for f in directory.rglob("*"):
        if not f.is_file():
            continue
        total += 1
        clean(f.name.encode(), f.name)
        clean(f.read_bytes(), str(f.relative_to(directory)))
        if f.suffix == ".xlsx":
            with ZipFile(f) as book:
                for n in book.namelist():
                    clean(book.read(n), (f.parent.name, n))
        elif f.suffix == ".pdf":
            reader = PdfReader(f)
            for i, page in enumerate(reader.pages):
                clean(page.extract_text().encode(), (f.parent.name, i))
                clean(page.get_contents().get_data(), (f.parent.name, i))
        elif f.suffix == ".nexora":
            p, blocks, manifest = read(f)
            clean(json.dumps(manifest).encode(), f.name)
            for k, entries in blocks.items():
                if k != "blob":
                    clean(json.dumps(entries).encode(), (f.name, k))
            models = {report["model"] for report in p["reports"]}
            for k, blob in blocks["blob"].items():
                clean(zlib.decompress(blob) if k in models else blob, f.name)
    return total


def check_tables(local, corpus):
    assert local["incomplete"] and local["lost"] == ["DEMO-GUID-C"]
    assert local["states"] == {"DEMO-GUID-A": "dane historyczne", "DEMO-GUID-C": "przerwano"}
    assert local["start"] == corpus["start"] and local["end"] == corpus["end"]
    a, = local["cards"]
    assert a["guid"] == "DEMO-GUID-A" and a["luid"] == 111 and a["index"] == 11
    assert a["dns"] == a["gateways"] == ["10.77.66.1"]
    assert a["ips"] == corpus["current"][0]["ips"]
    assert local["unassigned"] == 2 and local["redacted"] == 10
    assert all(row["guid"] == a["guid"] for t in ("neighbors", "routes", "sockets") for row in local[t])
    neighbor, = local["neighbors"]
    assert neighbor["ip"] == "10.77.66.1" and neighbor["mac"] == "02:11:22:33:44:01"
    assert [(r["prefix"], r["next_hop"]) for r in local["routes"]] == [
        ("10.77.66.0/24", "0.0.0.0"), ("0.0.0.0/0", "10.77.66.1")]
    assert len(local["sockets"]) == 8
    ports = {s["port"]: s for s in local["sockets"]}
    assert ports.keys() == {123, 502, *range(41000, 41006)}
    assert ports[41000]["remote"] == "10.77.66.1" and ports[41000]["remote_port"] == 443
    assert ports[123]["ip"] == "fe80::77%11" and ports[123]["proto"] == "UDP"
    assert [s["port"] for s in local["sockets"] if s["state"] == "Listen"] == [502]
    assert all(row["remote"] is None and row["remote_port"] is None
               for port, row in ports.items() if port != 41000)
    assert {(s["port"], s["ip"]) for s in local["review"]} == {(8902, "0.0.0.0"), (8903, "::")}
    assert all(not s["guid"] and not s["remote"] and s["remote_port"] is None for s in local["review"])


def check_gui(root, project, b):
    info = receipts(root)
    assert set(info) == {"fresh", "scope_tables", "scope_reopen"}
    for where, shot in (("scope_tables", "tcp"), ("scope_tables", "unassigned"),
                        ("scope_reopen", "sockets"), ("scope_reopen", "wildcards")):
        enabled(info[where][1], shot, "CSV")
    copies = list((root / "Inputs").glob("*.nexora"))
    assert len(copies) == 1
    reopened, blocks, _ = read(copies[0])
    assert reopened == project and blocks == b
    outcomes = set()
    exports = list((info["scope_tables"][1] / "Outputs").rglob("*.csv"))
    assert len(exports) == 2
    for path in exports:
        with path.open(encoding="utf-8-sig", newline="") as file:
            rows = list(csv.DictReader(file, delimiter=";"))
        ports = {int(r["port"]): r for r in rows}
        assert len(ports) == len(rows)
        if len(ports) == 7:
            assert set(ports) == {502, *range(41000, 41006)}
            assert ports[41000]["remote"] == "10.77.66.1" and ports[41000]["remote_port"] == "443"
            assert all(not row["remote"] and not row["remote_port"] for key, row in ports.items() if key != 41000)
            assert all(row["guid"] == "DEMO-GUID-A" for row in rows)
            outcomes.add("tcp")
        else:
            assert set(ports) == {8902, 8903}
            assert all(not r["guid"] and not r["remote"] and not r["remote_port"] for r in rows)
            outcomes.add("review")
    assert outcomes == {"tcp", "review"}
    return dict(exe=info["fresh"][0]["exe"], runs=len(info),
                actions=sum(r["actions"] for r, _ in info.values()),
                screens=sum(len(r["screens"]) for r, _ in info.values()))


def verify(root):
    folder = root / "Replay"
    identity = json.loads((root / "process.json").read_bytes())
    original = Path(__file__).with_name("scope.json").read_bytes()
    assert identity["input"].lower() == sha(original) and identity["process"]["Exit"] == 0
    corpus = json.loads(original)
    assert len(corpus["current"]) == 4 and len(corpus["sockets"]) == 15
    # Positive controls ensure the negative detector is actually exercised.
    for marker in FORBIDDEN:
        assert marker.encode() in original, marker
    files = scan(root)
    p, blocks, manifest = read(folder / "Scope-DEMO.nexora")
    assert manifest["purpose"] == "Project" and p["demo"] and len(p["reports"]) == 18
    s, = blocks["snapshot"].values()
    assert s["profile"] == "Full" and s["incomplete"]
    check_tables(s["local"], corpus)
    partial, parts, receipt = read(folder / "Selection-DEMO.nexora")
    assert receipt["purpose"] == "Selection" and partial["reports"] == p["reports"]
    assert parts["snapshot"] == blocks["snapshot"] and parts["blob"] == blocks["blob"]
    anon, anonymous, receipt = read(folder / "Anonymous-DEMO.nexora")
    assert receipt["purpose"] == "Anonymous" and not anon["reports"] and not anonymous["snapshot"]
    exported = json.loads((folder / "DEMO-TECH.json").read_bytes())
    assert exported["local"] == s["local"]
    for ext in ["svg", "graphml", "drawio", "png"]:
        assert (folder / f"DEMO-MAP.{ext}").stat().st_size > 100
    assessments = []
    for r in p["reports"]:
        assert r["snapshot"] == s["id"]
        sub = folder / r["kind"]
        assert (sub / "document.pdf").read_bytes() == blocks["blob"][r["pdf"]]
        model = json.loads(zlib.decompress(blocks["blob"][r["model"]]))
        assert model["pages"] == json.loads((sub / "pages.json").read_bytes())
        assert len(model["pages"]) == len(list(sub.glob("view-*.png")))
        assessments.append(review(sub))
    assert len({x["code"] for x in assessments}) == 18
    state = check_gui(root / "Interface", p, blocks)
    assert state["exe"] == identity["exe"]
    return dict(**state, documents=len(assessments), pages=sum(x["pages"] for x in assessments),
                cells=sum(x["values"] for x in assessments), scanned_files=files,
                forbidden=len(FORBIDDEN), excluded_matches=0, redacted=s["local"]["redacted"])


if __name__ == "__main__":
    path = Path(sys.argv[1])
    summary = verify(path)
    with (path / "validated-scope.json").open("x", encoding="utf-8") as file:
        json.dump(summary, file, indent=2)
    print(json.dumps(summary))
