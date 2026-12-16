"""Validate the application outputs after isolated project and PDF reopening."""
import json
from pathlib import Path
import sys

from portable import read, sha

KINDS = set("SUM TECH INV RTR WAN REQ ACC REG MAP SVC CFG RISK KSC DIFF PLAN LIFE PORT STD".split())


def verify_demo(project_file, exported):
    project, data, meta = read(project_file)
    assert project["demo"] and meta["schema"] == 2 and meta["purpose"] == "Project"
    assert len(data["asset"]) == 82 and len(data["snapshot"]) == 3
    assert {s["number"] for s in data["snapshot"].values()} == {1, 2, 3}
    assert not any(f["external"] for f in project["data"]["files"].values())
    assert len(project["reports"]) == len(KINDS)
    reports = {r["kind"]: r for r in project["reports"]}
    assert reports.keys() == KINDS
    assert len({r["id"] for r in reports.values()}) == len(KINDS)
    for code, path in exported.items():
        record = reports[code]
        original = data["blob"][record["pdf"]]
        assert original == path.read_bytes() and record["pdf"] == sha(original)
    return dict(assets=len(data["asset"]), snapshots=len(data["snapshot"]),
                revision=project["revision"], reports=len(reports),
                checked=sorted(exported.keys()), blobs=len(data["blob"]))


def check(source, root):
    editable = root / "Inputs" / "DEMO.nexora"
    before, after = read(source), read(editable)
    assert before == after
    assert source.read_bytes() == editable.read_bytes()
    reports = list(root.glob("Restart-*/Outputs/*.pdf"))
    assert len(reports) == 2
    pdfs = {}
    for kind in ("SUM", "REQ"):
        report, = [f for f in reports if f"-{kind}-" in f.name]
        pdfs[kind] = report
    return verify_demo(editable, pdfs)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run acceptance checks without -O")
    source, root = map(Path, sys.argv[1:])
    result = json.dumps(check(source, root))
    with (root / "independent.json").open("x", encoding="utf-8") as file:
        file.write(result)
    print(result)
