"""Independent oracle for the 10-interface historical DEMO scenario, all O&M outcomes."""
from collections import Counter
import io
import json
from pathlib import Path
import re
import sys
import zlib
import pypdfium2 as pdfium
from pypdf import PdfReader
from profiles import PLANS, documents, controls, enabled, read, receipts, sha
from audits import spreadsheet
from replay import same_issued

FILE = "Operations-DEMO.nexora"
WIN, CAP, USER = "Windows", "Metadane z powiązaniem karty", "Rejestr projektu"
OK, REVIEW, SHORT, OUT = "OBSERVED", "REVIEW", "SHORT", "OUTSIDE"
LABELS = {OK: "Opis próbki", REVIEW: "Do weryfikacji", SHORT: "Za mało danych", OUT: "Poza obserwacją"}


def oracle():
    expected = {}
    for i in range(1, 11):
        def add(source, rule, state=OK, baseline=False):
            key = f"if:G{i:02}:1", source, "OM." + rule
            assert key not in expected
            expected[key] = (state, baseline)
        add(WIN, "LINK", {3: REVIEW, 4: SHORT, 9: REVIEW}.get(i, OK))
        add(WIN, "GROUP", {2: REVIEW, 4: SHORT, 7: REVIEW, 9: SHORT}.get(i, OK), i not in (4, 8, 9))
        if i in (5, 6):
            add(USER, "CYCLE", OUT)
        if i == 5:
            add(WIN, "CYCLE", OUT)
            continue
        base = i not in (4, 7, 8, 9)
        add(CAP, "GROUP", {2: REVIEW, 4: SHORT, 7: SHORT}.get(i, OK), base)
        add(CAP, "RESET", {2: REVIEW, 4: SHORT, 7: SHORT}.get(i, OK), base)
        add(CAP, "CYCLE", {2: REVIEW, 3: REVIEW, 4: SHORT, 7: SHORT, 9: REVIEW}.get(i, OK))
        add(CAP, "LLDP", OUT if i == 1 else OK)
        if i in (2, 6, 7, 8):
            add(CAP, "REPLY", REVIEW if i == 2 else OUT, i == 2)
    assert len(expected) == 63
    return expected


def observation_checks(snaps, records):
    earlier, reference, current = snaps
    assert reference["local"] == current["local"] and reference["cutoff"] == current["cutoff"]
    assert current["versions"]["operations"] == "OM.2"
    assert reference["register"]["sources"] == current["register"]["sources"]
    assert current["register"]["records"] == records
    for uid, source in reference["register"]["records"].items():
        assert records[uid] == source
    assert not any(v["section"] == "insight" for s in snaps[:2] for v in s["register"]["records"].values())
    insights = {k: v for k, v in records.items() if v["section"] == "insight"}
    assert len(insights) == 65
    expected = oracle()
    cards = {f"if:{c['guid']}:1": c["name"] for c in current["local"]["cards"]}
    assert len(cards) == 10 and len(set(cards.values())) == 10
    binding = {}
    total_baselines = 0
    for row in insights.values():
        d = row["data"]
        source, domain, name = d["origin"], row["domain"], d["id"]
        assert d["version"] == "OM.2" and not row["approved"] and d["state"] in LABELS
        assert all(d[k].strip() for k in ("name", "difference", "window", "significance", "limitations", "recommendation"))
        assert d["window"].count(" UTC") == 2 and int(d["count"]) >= 0
        assert not row["asset"] and all(ref in records for ref in row["refs"])
        refs = [records[ref] for ref in row["refs"]]
        assert all(r["domain"] == domain for r in refs)
        if name == "OM.BIND":
            assert len(refs) in (2, 3) and "TAP DEMO" in d["window"] and domain in d["window"]
            assert d["state"] == REVIEW and "HA" in d["limitations"] and "proxy ARP" in d["limitations"]
            assert all((r["data"]["vrf"], r["data"]["l2_domain"]) == ("A", "L2.1") for r in refs)
            assert all(r["data"]["vlan"] == "10" and r["data"]["ip"] == "198.51.100.5" for r in refs)
            binding[len(refs)] = d["significance"]
            if len(refs) == 2:
                assert ".200 UTC" in d["window"]
            else:
                assert sorted(r["section"] for r in refs) == ["arp", "arp", "dhcp"]
            continue
        state, baseline = expected.pop((domain, source, name))
        assert state == d["state"], (domain, name, state, d["state"])
        if source in (WIN, CAP):
            assert cards[domain] in d["window"], (domain, name, d["window"])
        if baseline:
            assert d["baseline_snapshot"] == earlier["id"] and "pomiar odniesienia 01" in d["difference"]
            total_baselines += 1
        else:
            assert "baseline_snapshot" not in d
        if source == CAP:
            assert row["source"] in current["register"]["sources"]
            assert sum(r["section"] == "capture" and r["source"] == row["source"] for r in refs) == 1
        if name == "OM.CYCLE" and source == CAP:
            assert any(r["section"] == "flow" for r in refs)
            assert int(d["count"]) == (3 if domain == "if:G04:1" else 49)
            assert ("lokalnym zdarzeniem" in d["significance"]) == (domain in ("if:G03:1", "if:G09:1"))
            assert any(r["section"] == "standard" for r in refs) == (domain not in ("if:G06:1", "if:G08:1"))
        if name == "OM.LLDP":
            assert "Brak tagu nie wyklucza VLAN" in d["limitations"]
            assert ("Szafa testowa DEMO" in d["difference"]) == (domain == "if:G02:1")
            assert any(r["section"] == "lldp" for r in refs) == (domain == "if:G02:1")
        if name == "OM.REPLY":
            assert ("12 w odwrotnym" in d["difference"]) == (state == REVIEW)
            assert "Widoczność nie dowodzi odpowiedzi aplikacji" in d["limitations"]
        if name == "OM.GROUP" and domain == "if:G02:1":
            assert "50.00%" in d["difference"] and "poprzednio" in d["difference"]
            assert ("8.00 pak./s" if source == WIN else "4.17 pak./s") in d["difference"]
    assert not expected and total_baselines == 18
    assert len(binding) == 2 and "Sprzeczne" in binding[2] and "DHCP" in binding[3]
    return insights


def check_sheet(folder, insights):
    table = spreadsheet(folder)
    assert len(table) == len(insights) and {r["uuid"] for r in table} == set(insights)
    values = 0
    for exported in table:
        original = insights[exported["uuid"]]
        common = dict(
            asset_uuid="", uuid=original["id"], revision=str(original["revision"]), domain=original["domain"],
            ot_source=original["source"] or "", ot_updated=str(original["modified"]), ot_approved="false",
            ot_author=original["author"], ot_time=str(original["at"]), ot_schema="OTREG1", ot_section="insight"
        )
        expected = {"baseline_snapshot": "", **original["data"], **common}
        assert set(filter(None, re.split(r"[;,\s]+", exported["refs"]))) == set(original["refs"])
        assert set(exported) == set(expected) | {"refs"}
        for k, value in expected.items():
            assert exported[k] == value, (k, exported[k], value)
        values += len(exported)
    return values


def official(p, b, insights, output):
    report, = [r for r in p["reports"] if r["kind"] == "TECH"]
    data = b["blob"][report["pdf"]]
    model = json.loads(zlib.decompress(b["blob"][report["model"]]))
    section, = [x for x in model["document"]["sections"] if x["title"] == "Wnioski eksploatacyjne"]
    assert set(section["refs"]) == set(insights) and len(section["refs"]) == len(insights)
    for uid, values in zip(section["refs"], section["rows"], strict=True):
        d = insights[uid]["data"]
        title = f"{d['name']}\n{d['id']} • {d['version']}\n{LABELS[d['state']]} • n = {d['count']}"
        expected = [title, d["window"] + "\n" + d["origin"]]
        expected.extend(d[k] for k in ("difference", "significance", "limitations", "recommendation"))
        assert expected == values, (uid, expected, values)
    pdf = PdfReader(io.BytesIO(data), strict=True)
    assert not pdf.metadata or not any(pdf.metadata.get(k) for k in ("/Creator", "/Producer", "/Author"))
    assert "/Metadata" not in pdf.trailer["/Root"] and sha(data) == model["sha256"]
    assert not re.search(rb"Nexora|printpdf|[A-Z]:[\\/](?:Users|Windows)", data, flags=re.I)
    with pdfium.PdfDocument(data) as renderer:
        assert len(renderer) == len(pdf.pages) == len(model["pages"]) > 0
        for i, (page, display) in enumerate(zip(pdf.pages, model["pages"], strict=True), 1):
            evidence = page.extract_text()
            printed = "".join(op["Text"]["s"] for op in display["ops"] if "Text" in op)
            assert evidence and "".join(evidence.split()) == "".join(printed.split()), i
            image = renderer[i-1].render(scale=1.5).to_pil()
            image.save(output / f"TECH-{i:03}.png")
    return len(pdf.pages), len(section["rows"]) * len(section["heads"])


def validate(source, output):
    folder = output / "Interface"
    original = read(source / FILE)
    final = read(folder / "Inputs" / FILE)
    same_issued(original, final)
    p, blocks, _ = final
    assert len(original[1]["snapshot"]) == 2 and not original[0]["reports"]
    snaps = sorted(blocks["snapshot"].values(), key=lambda s: s["number"])
    assert [s["number"] for s in snaps] == [1, 2, 3]
    assert p["demo"] and not p["prefs"].get("audit_stage") and len(p["reports"]) == 6
    pages = documents(p, blocks, snaps[-1], PLANS["Full"], False)
    insights = observation_checks(snaps, blocks["record"])
    info = receipts(folder)
    assert set(info) == {"fresh", "operations_run", "operations_reopen"}
    _, run = info["operations_run"]
    _, later = info["operations_reopen"]
    enabled(run, "qualified", "Migawka odniesienia")
    enabled(run, "earlier", "Mapa migawki")
    enabled(run, "reply", "OM.REPLY   /   Brak widocznej odpowiedzi")
    enabled(run, "back", "Eksportuj wyniki")
    for item in ("lease", "conflict"):
        enabled(later, item, "OM.BIND   /   Historia IP–MAC")
    for idx in (1, 2, 3):
        enabled(later, "history", f"{idx:02}   /   2026-12-16   /   Pełny")
    assert len([w for w in controls(run, "found") if w["label"].startswith("Wnioski eksploatacyjne · ")
                and "OM.REPLY • OM.2\nDo weryfikacji • n = 50" in w["label"]]) == 1
    cells = check_sheet(run, insights)
    tech, table = official(p, blocks, insights, output)
    data = dict(exe=info["fresh"][0]["exe"], processes=len(info), actions=sum(r["actions"] for r, _ in info.values()),
                screens=sum(len(r["screens"]) for r, _ in info.values()), rules=dict(Counter(r["data"]["id"] for r in insights.values())),
                states=dict(Counter(r["data"]["state"] for r in insights.values())), total=len(insights), xlsx=cells,
                references=18, reports=6, pages=pages, technicalPages=tech, technicalValues=table, snapshots=len(snaps))
    (output / "summary.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
    print("PASS", json.dumps(data))


if __name__ == "__main__":
    validate(Path(sys.argv[1]), Path(sys.argv[2]))
