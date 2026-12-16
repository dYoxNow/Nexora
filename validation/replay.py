"""Verify resumed document sets against the file saved at interruption."""
from pathlib import Path
import json
import sys
import zlib
from preferences import csv_check, profile
from profiles import PLANS, controls, documents, enabled, read, receipts, sha


def same_issued(initial, current):
    p, blocks, _ = initial
    q, after, _ = current
    assert q["demo"] and q["id"] == p["id"] and q["revision"] > p["revision"]
    for key, snapshot in blocks["snapshot"].items():
        assert after["snapshot"][key] == snapshot
    assert q["reports"][:len(p["reports"])] == p["reports"]
    for record in p["reports"]:
        for key in ("pdf", "model"):
            digest = record[key]
            assert blocks["blob"][digest] == after["blob"][digest]


def validate(source, folder, earlier):
    name = ("Earlier" if earlier else "Interrupt") + "-DEMO.nexora"
    original = read(source / name)
    main = folder / "Inputs" / name
    saved = original if earlier else read(folder / "interrupted.nexora")
    final = read(main)
    if not earlier:
        same_issued(original, saved)
    same_issued(saved, final)
    previous, base, _ = saved
    p, blocks, _ = final
    assert p["data"] == previous["data"] and base["asset"] == blocks["asset"]
    assert blocks["snapshot"] == base["snapshot"]
    s = sorted(blocks["snapshot"].values(), key=lambda s: s["number"])
    assert [a["number"] for a in s] == list(range(1, 6 if earlier else 5))
    target = s[3]
    assert previous["prefs"]["audit_stage"] == "reports"
    assert previous["prefs"]["audit_snapshot"] == target["id"]
    assert not p["prefs"].get("audit_stage") and not p["prefs"].get("audit_snapshot")
    plan = ["SUM", "INV", "REQ"] if earlier else PLANS["Full"]
    started = previous["reports"][7:]
    assert 0 < len(started) < len(plan)
    assert [r["kind"] for r in started] == plan[:len(started)]
    assert len(p["reports"]) == len(plan) + 7
    assert len({r["id"] for r in p["reports"]}) == len(p["reports"])
    assert all(r["snapshot"] == target["id"] for r in p["reports"][7:])
    pages = documents(p, blocks, target, plan, False)
    local = profile(folder, main, p["id"])
    assert not local["online"]["check_enabled"]
    assert target["profile"] == ("Custom" if earlier else "Full")
    assert local["profile"] == ("Quick" if earlier else "Ot")
    info = receipts(folder)
    resumed = "resume_earlier" if earlier else "report_resume"
    last = "verify_profile" if earlier else "verify_resumed"
    assert set(info) == {"fresh", resumed, last} | (set() if earlier else {"report_interrupt"})
    review = info[resumed][1]
    enabled(review, "earlier" if earlier else "reopened", "Wznów raporty")
    enabled(review, "done" if earlier else "complete", "Zobacz wyniki")
    pane = "review" if earlier else "snap"
    for r in p["reports"][7:]:
        assert any(c["label"] == r["title"] for c in controls(review, pane))
    enabled(review, pane, "Mapa migawki")
    enabled(review, "sample", "Punkt DEMO")
    again = info[last][1]
    enabled(again, "later", "Szybki" if earlier else "OT")
    assert not any(c["label"] == "Wznów raporty" for c in controls(again, "later"))
    assert any(c["label"].startswith("04   /") and c["label"].endswith("Własny" if earlier else "Pełny")
               for c in controls(again, "frozen"))
    cells = 0
    if earlier:
        assert target["approved"] and started[0]["approved"] and len(started) == 1
        assert s[4]["profile"] == "Ot" and not s[4]["local"]["cards"]
        assert len(blocks["asset"]) == len(s[4]["register"]["assets"]) == 83
        assert len(target["register"]["assets"]) == 82
        enabled(review, "warning", "Rozpocznij nowy audyt")
        enabled(review, "warning", "Anuluj")
        enabled(review, pane, "Urządzenia   82")
        files = folder / "Files"
        csv_file, = files.rglob("*.csv")
        cells = csv_check(csv_file, target["register"]["assets"])
        full, = files.rglob("Dokumentacja-*.nexora")
        assert read(full)[:2] == final[:2]
        exported = {sha(f.read_bytes()) for f in files.rglob("*.pdf")}
        assert len(exported) == len(plan)
        assert exported == {r["pdf"] for r in p["reports"][7:]}
        for marker in (b"DODANO-PO-ODCIECIU", b"LATE-MARKER"):
            assert marker in json.dumps(blocks["asset"]).encode()
            assert marker not in csv_file.read_bytes()
            for r in p["reports"][7:]:
                assert marker not in zlib.decompress(blocks["blob"][r["model"]])
    else:
        first = info["report_interrupt"][1]
        assert len(blocks["asset"]) == len(target["register"]["assets"]) == 1882
        enabled(first, "interrupted", "Wznów raporty")
        enabled(review, "changed", "OT")
        enabled(review, "changed", "Wznów raporty")
        assert not list((folder / "Files").rglob("*.pdf"))
        assert not list((folder / "Files").rglob("*.csv"))
    return dict(case=resumed, exe=info["fresh"][0]["exe"], input=sha((source / name).read_bytes()),
                preexisting=len(started), plan=plan, snapshots=len(s), reports=len(p["reports"]),
                current_assets=len(blocks["asset"]), snapshot_assets=len(target["register"]["assets"]),
                pages=pages, csv_cells=cells, runs=len(info),
                actions=sum(r["actions"] for r, _ in info.values()),
                screens=sum(len(r["screens"]) for r, _ in info.values()))


if __name__ == "__main__":
    source, earlier, interrupted = map(Path, sys.argv[1:])
    summaries = [validate(source, earlier, True), validate(source, interrupted, False)]
    assert summaries[0]["exe"] == summaries[1]["exe"]
    for folder, summary in zip((earlier, interrupted), summaries):
        print(json.dumps(summary))
        with (folder / "validated-replay.json").open("x", encoding="utf-8") as handle:
            json.dump(summary, handle, indent=2)
