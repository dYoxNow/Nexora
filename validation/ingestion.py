"""Verify the synthetic GUI scenarios using SQLite, hashes and captured controls."""
from portable import Path, sha, json, read, main_path
import argparse

def labels(folder, name):
    return [w["label"] for w in json.loads((folder / f"{name}.json").read_bytes())]

def data(root, case):
    runs = list(root.glob("Restart-*"))
    assert runs
    for run in runs:
        assert json.loads((run / 'result.json').read_bytes())["error"] is None
    if case.startswith("metadata"):
        mode = {"metadata": "Wykryto lokalnie", "metadata-other": "Nie można zweryfikować",
                "metadata-absent": "Nie wykryto"}[case]
        run = next(r for r in runs if (r / "selected.json").exists())
        for shot in ["selected", "checked", "dashboard", "reset"]:
            expected = "Nie wykryto" if shot == "reset" else mode
            controls = labels(run, shot)
            assert "Nmap   " + expected in controls
            if shot != "dashboard":
                assert "Sprawdź ponownie" in controls
                assert ("Oficjalna instalacja dla Windows" in controls) == (expected != "Wykryto lokalnie")
        return {"metadata": mode, "recheck": True, "reset": True}
    changing = case == "watch_active"
    watching = changing or case == "watch"
    rejecting = case == "xml_reject"
    quarantine = {"blocked.xml", "corrupt.xml"} if case in {"watch", "xml_reject"} else set()
    domain = "Obszar-testowy" if watching else "Strefa / B"
    profiles = [json.loads(f.read_bytes()) for f in (root / "Machine" / "Profiles").glob("*")]
    if changing:
        projects = {p["name"]: (p,d) for p,d,_ in [read(path) for path in root.glob("Files/**/Projekt/*.nexora")]}
        assert set(projects) == {"Drugi projekt", "Badanie syntetyczne"}
        p,d = projects["Badanie syntetyczne"]
        other, sec = projects["Drugi projekt"]
        assert other["revision"] == 1 and not sec["asset"] and not other["data"]["sources"]
        assert sum(bool(s["watched"]) for s in profiles) == 1 and len(profiles) == 2
        run = next(r for r in runs if (r / "initial.json").exists())
        first = labels(run,"initial")
        assert "XML   Błąd odczytu" in first
        assert [x for x in first if x.endswith(".xml")] == ["stable.xml"]
        assert "XML   Gotowy" in labels(run,"complete")
        isolated = labels(run,"isolated")
        assert "XML   Brak folderu" in isolated and "Dane   Brak raportu" in isolated
        assert not any(x.endswith(".xml") for x in labels(run,"quarantine")+isolated)
        profile = next(s for s in profiles if s["watched"])
    else:
        p,d,_ = read(main_path(root))
        assert len(profiles) == 1
        profile = profiles[0]
    assert p["name"] == "Badanie syntetyczne"
    if watching:
        assert Path(profile["watched"]).resolve() == (root/"Inputs").resolve()
        assert profile["watch_domain"] == domain
    else:
        assert profile["watched"] is None
    if case == "xml_group":
        expected = {f.name for f in (root/"Inputs").glob("*.xml")}
        assert len(expected) == 4 == len(profile["assigned"])
        assert expected == {Path(f["path"]).name for f in profile["assigned"]}
        for f in profile["assigned"]:
            assert f["enabled"] and f["mapping"]["section"] == "nmap" and f["mapping"]["domain"] == domain
    else:
        assert not profile["assigned"]
    if case in {"xml_drop","xml_group"}:
        copies = [read(f)[0] for f in root.rglob("przed-zmiana*.nexora")]
        assert any(c["revision"] == 1 and not c["data"]["sources"] for c in copies)
        if case == "xml_drop":
            assert sum((r / "drop.json").exists() for r in runs) >= 2
            assert any(c["revision"] == 4 and c["data"]["sources"] == p["data"]["sources"] for c in copies)
    sources = list(p["data"]["sources"].values())
    assert {s["name"] for s in sources if s["kind"] == "Kwarantanna"} == quarantine
    assert len({s["sha256"] for s in sources}) == len(sources) == len(quarantine)+(0 if rejecting else 3)
    assert p["revision"] == 1+len(sources)
    for s in sources:
        assert s["sha256"] == sha((root/"Inputs"/s["name"]).read_bytes())
        assert s["domain"] == domain
        assert s["count"] == len(s["hosts"])
        if s["kind"] == "Kwarantanna":
            assert s["issues"] and not s["complete"] and not s["hosts"]
        else:
            assert s["kind"] == "Nmap XML" and s["observed"] < s["imported"]
    assert len(d["asset"]) == (0 if rejecting else 4)
    if not rejecting:
        by_time = {s["observed"] : s for s in sources if s["hosts"]}
        report = by_time[1700000000000]
        assert report["complete"] and report["version"] == "DEMO"
        a,b = report["hosts"]
        assert (b["status"], b["ports"], b["addresses"]) == ("down", [], [["ipv4","192.0.2.25"]])
        assert a["status"] == "up" and a["at"] == 1700000045000
        assert a["names"] == ["Stacja Łódź • DEMO"] and a["os"] == ["DEMO (raport: 70)"]
        assert a["addresses"] == [["ipv4", "192.0.2.24"],["ipv6","2001:db8::24"],["mac","02:10:20:30:40:50"]]
        assert a["vendor"] == "DEMO NIC"
        assert [(r["protocol"], r["number"], r["state"]) for r in a["ports"]] == [
            ("udp",4599,"open|filtered"),("tcp",443,"open"),("tcp",1883,"closed"),("tcp",9000,"filtered")]
        assert [r["service"] for r in a["ports"]] == ["","https","",""]
        assert [a["ports"][1][k] for k in ("product","version","method","confidence")] == ["A & B","1","probed",9]
        ignore, = by_time[1700000800000]["hosts"]
        assert not ignore["names"]
        assert [(r["number"],r["state"]) for r in ignore["ports"]] == [(7,"closed|filtered")]
        if changing:
            third = by_time[1700000890000]
            assert third["complete"] and third["hosts"][0]["addresses"] == [["ipv4","192.0.2.198"]]
        else:
            interrupted = by_time[1700000900000]
            assert not interrupted["complete"] and interrupted["issues"]
            partial, = interrupted["hosts"]
            assert partial["addresses"] == [["ipv4","198.51.100.59"]]
            assert [(r["number"],r["state"]) for r in partial["ports"]] == [(8080,"unfiltered")]
        joined = json.dumps(d,ensure_ascii=False)
        for marker in ["IGNORED-VALUE","IGNORED-NAME","198.51.100.60","file:///ignored.xsl"]:
            assert marker not in joined
    return {"sources":len(sources)-len(quarantine),"revision":p["revision"],"assigned":len(profile["assigned"]),
            "quarantine":len(quarantine),"hosts":len(d["asset"]),"switch":changing}

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("root",type=Path)
    parser.add_argument("case",choices=("watch","watch_active","xml_group","xml_reject","xml_drop","metadata","metadata-other","metadata-absent"))
    args=parser.parse_args()
    print(json.dumps({args.case:data(args.root,args.case)},ensure_ascii=False))

