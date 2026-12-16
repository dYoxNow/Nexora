"""Read the actual closed EXE project at every step of the IP-less inventory cycle."""
import csv
import json
from pathlib import Path
import sys
from profiles import receipts, read, enabled, sha
from audits import spreadsheet
from portable import main_path

CASES = "new observe keep branch repeat newdecision duplicate restore reopen".split()
TITLE = "Przekaźnik lokalny DEMO"
INITIAL = dict(TOR_PROJEKTU="0012", name=TITLE, role="plc", site="Dolina")
FIELDS = dict(**INITIAL, vendor="Wytwórca DEMO", serial="000042", model="PLC-042")
PLAN = dict(model="PLAN-014")
INCOMING = {**FIELDS, "model": "PLC-043", "vendor": "Wersja z przeglądu DEMO", "TOR_PROJEKTU": "0019"}
OBSERVATIONS = dict(at="2026-12-16T08:30:00Z", firmware="FW-003", model="OBS-430", serial="000042", vendor="Źródło serwisowe DEMO")


def asset(data, uid):
    _, blocks, _ = data
    assert len(blocks["asset"]) == 83
    a = blocks["asset"][uid]
    assert a["data"]["name"] == TITLE and not a["data"].get("ip") and "ip" not in a["observations"]
    assert a["lifecycle"] == "current" and a["domain"] == "PV-05"
    assert a["design"] == PLAN and not a["attachments"] and not a["links"]
    return a


def tabular(data, a):
    p, _, _ = data
    expected = dict(**a["data"], ot_schema="OTREG1", ot_section="asset", uuid=a["id"],
                    revision=str(a["rev"]), ot_author=p["author"], domain="PV-05", lifecycle="current",
                    ot_updated=str(a["updated"]), ot_approved="serial; vendor")
    for k, entries in a["observations"].items():
        if k not in expected:
            expected[k] = entries[0]["value"]
    return expected


def validate(base):
    root = base / "Interface"
    info = receipts(root)
    assert set(info) == {"asset_" + case for case in CASES}
    data = {stage: read(base / ("asset_" + stage + ".nexora")) for stage in CASES}
    start, orig, _ = data["new"]
    assert start["demo"] and len(orig["snapshot"]) == 3 and len(start["reports"]) == 7
    uid, = [a["id"] for a in orig["asset"].values() if a["data"].get("name") == TITLE]
    main = read(main_path(root))
    assert main[:2] == data["reopen"][:2]
    first = asset(data["new"], uid)
    assert first["rev"] == 2 and first["data"] == FIELDS and not first["observations"]
    assert first["approved"] == ["serial", "vendor"]
    e = [item for item in start["history"] if item["target"] == uid]
    assert len(e) == 2 and not e[0]["previous_asset"]
    assert e[1]["previous_asset"]["rev"] == 1 and e[1]["previous_asset"]["data"] == INITIAL
    before, = (root / "Outputs").glob("*.csv")
    assert before.read_bytes().startswith(b"\xef\xbb\xbf")
    with before.open("r", encoding="utf-8-sig", newline="") as stream:
        row, = csv.DictReader(stream, delimiter=";")
    assert {k: v for k, v in row.items() if v} == tabular(data["new"], first)
    assert len(row) >= 100
    frozen = set(start["data"]["sources"])
    seen = asset(data["observe"], uid)
    assert seen["rev"] == 3 and seen["data"] == FIELDS and seen["approved"] == first["approved"]
    assert set(seen["observations"]) == set(OBSERVATIONS)
    observed_id, = set(data["observe"][0]["data"]["sources"]) - frozen
    for key, items in seen["observations"].items():
        observation, = items
        assert observation["source"] == observed_id and observation["at"] == 1797409800000
        assert observation["value"] == OBSERVATIONS[key]
    returned_id, = set(data["keep"][0]["data"]["sources"]) - frozen - {observed_id}
    for path, key in [("Serwis-DEMO.csv", observed_id), ("Arkusz-DEMO.csv", returned_id)]:
        src = data["keep"][0]["data"]["sources"][key]
        assert src["sha256"] == sha((root / "Inputs" / path).read_bytes())
    for name in ("keep", "branch", "repeat"):
        assert asset(data[name], uid) == seen
    s0 = data["keep"][1]["snapshot"]
    new_id, = set(data["branch"][1]["snapshot"]) - set(s0)
    branch = data["branch"][1]["snapshot"][new_id]
    assert branch["number"] == 4 and branch["incomplete"] and branch["versions"]["source"] == "import"
    assert len(branch["versions"]["import_basis"]) == 64
    alternative = branch["register"]["assets"][uid]
    assert alternative["rev"] == 4 and alternative["data"] == INCOMING and alternative["approved"] == ["serial"]
    assert alternative["observations"] == seen["observations"] and alternative["design"] == PLAN
    accepted = asset(data["newdecision"], uid)
    assert accepted["rev"] == 4 and accepted["data"] == INCOMING and accepted["approved"] == ["serial"]
    for first_case, later in [("branch", "repeat"), ("newdecision", "duplicate"), ("restore", "reopen")]:
        assert data[first_case][:2] == data[later][:2], (first_case, later)
    restored = asset(data["restore"], uid)
    assert restored["rev"] == 5 and restored["data"] == FIELDS and restored["approved"] == first["approved"]
    for name, (p, blocks, _) in data.items():
        current = asset(data[name], uid)
        assert p["reports"] == start["reports"] and p["map"] == start["map"] and p["id"] == start["id"]
        assert blocks["record"] == orig["record"] and blocks["blob"] == orig["blob"]
        assert all(blocks["asset"][key] == v for key, v in orig["asset"].items() if key != uid)
        assert all(blocks["snapshot"][key] == v for key, v in orig["snapshot"].items())
        assert len(blocks["snapshot"]) == (4 if CASES.index(name) >= 3 else 3)
        if CASES.index(name) >= 3:
            assert blocks["snapshot"][new_id] == branch
        if CASES.index(name) >= 2:
            assert p["data"]["sources"] == data["keep"][0]["data"]["sources"]
        if name != "new":
            assert current["observations"] == seen["observations"]
    events = [v for v in main[0]["history"] if v["target"] == uid]
    assert [v["previous_asset"]["rev"] for v in events[1:]] == [1, 2, 3, 4]
    assert events[2]["previous_asset"] == first and events[3]["previous_asset"] == seen
    assert events[-1]["previous_asset"] == accepted and all(v["author"] == start["author"] for v in events)
    for name, shot in (("keep", "conflicted"), ("branch", "conflict_again"),
                       ("repeat", "conflict_again"), ("newdecision", "conflict_again")):
        d = info["asset_" + name][1]
        enabled(d, shot, "Scal i zapisz", False)
        enabled(d, "accept", "Scal i zapisz")
    enabled(info["asset_duplicate"][1], "identical", "Scal i zapisz")
    panel = info["asset_branch"][1]
    enabled(panel, "details", "Pomiary", False)
    enabled(panel, "details", "Eksportuj rewizję")
    enabled(panel, "measurement", "Migawka pomiaru")
    enabled(panel, "defaultaudit", "Migawka źródłowa")
    enabled(panel, "separate", "Dostosuj sekcje")
    enabled(panel, "latest", "Rozpocznij audyt")
    enabled(root, "subset", "Poprzednie kolumny", False)
    enabled(root, "next", "Poprzednie kolumny")
    enabled(root, "subset", "Wiersz podglądu 1")
    out, = spreadsheet(info["asset_reopen"][1])
    expected = tabular(main, restored)
    assert {k: v for k, v in out.items() if v} == expected, (expected, {k: v for k, v in out.items() if v})
    backups = [read(f) for f in (main_path(root).parent.parent / "Kopie").glob("przed-zmiana-*.nexora")]
    assert len(backups) >= 5
    for name in ("new", "observe", "keep", "repeat", "newdecision"):
        assert any(data[name][:2] == b[:2] for b in backups), name
    result = dict(exe=info["asset_new"][0]["exe"], processes=len(info), revisions=[asset(data[n], uid)["rev"] for n in CASES],
                  controls=sum(r["actions"] for r, d in info.values()), images=sum(len(r["screens"]) for r, d in info.values()),
                  sourceFiles=2, evidence=len(OBSERVATIONS), assets=len(orig["asset"]), independentBranch=1,
                  unchangedArchivedReports=len(start["reports"]), backups=len(backups), csv=len(row), xlsx=len(out))
    (base / "summary.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print("PASS", json.dumps(result))


if __name__ == "__main__":
    validate(Path(sys.argv[1]))
