"""Independent checks for the assigned DEMO and the actual portable renderer."""
import csv
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network
from pathlib import Path
import io
import json
import re
import sys
import zlib

import pypdfium2 as pdfium
from pypdf import PdfReader

from profiles import PLANS, controls, documents, enabled, read, receipts, sha


FILE = 'VPN-DEMO.nexora'
PROTOCOLS = ["L2TP/IPsec", "SSTP", "OpenVPN", "FortiClient SSL VPN", "FortiClient IPsec", "IPsec"]
NAMES = ["l2tp_ipsec", "sstp", "open_vpn", "forti_ssl", "forti_ipsec", "ipsec"]


def path_match(local, address, directory, shot, selected=None):
    dst = ip_address(address)
    found = []
    adapters = {a["guid"]: a for a in local["cards"]}
    for route in local["routes"]:
        if selected and route["guid"] != selected:
            continue
        net = ip_network(route["prefix"], strict=True)
        if dst not in net:
            continue
        a = adapters[route["guid"]]
        metric = a["metric" + str(dst.version)]
        total = metric + route["metric"]
        cost = f'{route["metric"]} + {metric} = {total}'
        found.append((-net.prefixlen, total, a["name"], route["prefix"], cost))
    found.sort()
    top = sum(v[:2] == found[0][:2] for v in found)
    # Include the last, clipped row in addition to the controls visible now.
    rows = json.loads((directory / (shot + ".json")).read_bytes())
    summary, = [e["label"] for e in rows if e["label"].startswith(("Pasujące trasy", "Matching routes"))]
    assert list(map(int, re.findall(r"\d+", summary))) == [len(found), top]
    costs = [e["label"] for e in rows if re.fullmatch(r"\d+ \+ \d+ = \d+", e["label"])]
    labels = [e["label"] for e in rows if "→" in e["label"] and "Punkt" in e["label"]]
    for (_, _, name, prefix, expected), label, cost in zip(found, labels, costs, strict=True):
        assert name in label and prefix in label and cost == expected, (label, cost)
    return len(found), top


def verify_csv(output, local):
    files = list((output / 'Interface').rglob("*.csv"))
    file, = files
    with file.open(encoding="utf-8-sig", newline="") as stream:
        parsed = list(csv.reader(stream, delimiter=';'))
    columns = ["name", "prefix", "next_hop", "metric", "protocol", "origin", "age", "guid", "at"]
    assert parsed[0] == columns
    expected = []
    for r in local["routes"]:
        if r["guid"] == "DEMO-CARD-3":
            when = datetime.fromtimestamp(r["at"] / 1000, tz=timezone.utc)
            expected.append(["Punkt 03 DEMO", *(str(r[k]) for k in columns[1:-1]), when.strftime("%Y-%m-%d %H:%M:%S UTC")])
    assert len(expected) == 5 and parsed[1:] == expected
    return len(expected) * len(columns)


def reports(output, p, blocks, snap):
    pages = documents(p, blocks, snap, PLANS["Ot"], False)
    reviewed = {}
    detail = {}
    for report in p["reports"]:
        kind = report["kind"]
        model = json.loads(zlib.decompress(blocks["blob"][report["model"]]))
        raw = blocks["blob"][report["pdf"]]
        assert report["pdf"] == sha(raw)
        parsed = PdfReader(io.BytesIO(raw), strict=True)
        assert not parsed.metadata or not any(parsed.metadata.get(k) for k in ("/Author", "/Creator", "/Producer"))
        if kind in ("TECH", "WAN"):
            section, = [v for v in model["document"]["sections"] if v["title"] == "VPN i trasy tuneli"]
            assert section["required"]
            rows = section["rows"]
            assert len(rows) == 7
            for i, proto in enumerate(PROTOCOLS):
                row = rows[i]
                assert row[0] == f"Punkt {i + 1:02} DEMO • Up"
                assert row[1].startswith(proto + " • operator")
                if i < 5:
                    assert "osobna karta" in row[1] and row[2] == f"Sieć nr {i + 11}"
                else:
                    assert "wspólna karta" in row[1] and "Cała karta" in row[2]
            assert rows[6][1] == "Wintun • wskazówka Windows" and rows[6][2] == "Osobna obserwacja"
            assert "pominięte 2" in rows[6][4]
            assert "szczegółowe 1" in rows[0][3]
            assert "/0" in rows[1][3] and "/1" in rows[2][3]
            assert rows[2][4] == "2000::/4 + 3000::/4"
            assert "szczegółowe 1" in rows[3][4]
            sections = {v["title"]: v for v in model["document"]["sections"]}
            internet = sections["Dostęp do sieci zewnętrznych"]
            assert [(r[0], r[1]) for r in internet["rows"]] == [
                (f"Punkt {n:02} DEMO\nlaptop", f"IPv{ip}") for n in range(1, 9) for ip in (4, 6)]
            lookup = snap["register"]["records"]
            insights = sections["Wnioski eksploatacyjne"]
            keys = [(d["window"], d["id"], d["origin"], ref)
                    for ref in insights["refs"] for d in [lookup[ref]["data"]]]
            assert len(keys) == 24 and keys == sorted(keys)
            detail[kind] = rows
        with pdfium.PdfDocument(raw) as renderer:
            assert len(renderer) == len(parsed.pages) == len(model["pages"]) > 0
            for i, (page, display) in enumerate(zip(parsed.pages, model["pages"], strict=True), 1):
                evidence = page.extract_text()
                printed = "".join(op["Text"]["s"] for op in display["ops"] if "Text" in op)
                assert evidence and "".join(evidence.split()) == "".join(printed.split()), (kind, i)
                raster = renderer[i - 1].render(scale=1.5).to_pil()
                raster.save(output / f"{kind}-{i:03}.png")
        reviewed[kind] = len(parsed.pages)
    assert detail["WAN"] == detail["TECH"]
    assert pages == sum(reviewed.values())
    return reviewed


def main(source, output):
    info = receipts(output / "Interface")
    assert set(info) >= {"fresh", "vpn_run", "vpn_reopen", "vpn_en"}
    original, old, _ = read(source / FILE)
    p, blocks, _ = read(output / "Interface" / "Inputs" / FILE)
    assert p["id"] == original["id"] and p["demo"] and not original["reports"]
    before, after = sorted(blocks["snapshot"].values(), key=lambda s: s["number"])
    assert before == old["snapshot"][before["id"]]
    assert after["local"] == before["local"] and before["cutoff"] == after["cutoff"]
    assert after["versions"]["vpn"] == "VPN.1"
    assert after["profile"] == "Ot" and len(p["reports"]) == 4
    local = after["local"]
    cards = local["cards"]
    assert len(cards) == 8 and len(local["routes"]) == 15
    for i, a in enumerate(cards[:6]):
        assert a["vpn"]["binding"] == {"protocol": NAMES[i], "shared": i == 5}
        assert a["vpn"]["site"] == (i + 11 if i < 5 else 0)
    assert "vpn" not in cards[6] and cards[7]["vpn"]["binding"] is None
    assert sum(map(len, local["rates"].values())) == 480
    records = after["register"]["records"].values()
    conclusions = [r for r in records if r["section"] == "internet"]
    assert len(conclusions) == 16 and {r["data"]["result"] for r in conclusions} == {"UNKNOWN"}
    matched, = [r for r in conclusions if r["data"]["status"] == "Zatwierdzona polityka"]
    assert matched["data"]["guid"] == "DEMO-CARD-3" and matched["data"]["family_ip"] == "IPv4"
    assert matched["data"]["zone"] == "Centrala DEMO" and matched["domain"].endswith(":vpn:openvpn:13")
    assert len(set(r["domain"] for r in conclusions)) == 8
    for scenario in ("vpn_run", "vpn_reopen", "vpn_en"):
        active = info[scenario][1]
        assert path_match(local, "10.40.1.64", active, "v4") == (7, 2)
    english = info["vpn_en"][1]
    enabled(english, "routes", "Tunnel register")
    enabled(english, "table", "CSV")
    assert path_match(local, "fd42:ffaa::4", english, "v6") == (2, 1)
    assert any(c["label"].startswith("Enter one unicast") for c in controls(english, "invalid"))
    assert any("operator • dedicated adapter" in c["label"] for c in controls(english, "plot"))
    ui = info["vpn_run"][1]
    assert path_match(local, "fd42:ffaa::4", ui, "v6") == (2, 1)
    assert path_match(local, "10.40.1.64", ui, "v4one", "DEMO-CARD-3") == (2, 1)
    enabled(ui, "lan", "Pokaż cały pomiar")
    enabled(ui, "openvpn", "Trasy karty")
    for shot in ("dns", "link"):
        assert any(c["label"].startswith("Podaj jeden adres") for c in controls(ui, shot))
    assert any("wspólna karta" in c["label"] for c in controls(ui, "whole"))
    total = verify_csv(output, local)
    pages = reports(output, p, blocks, after)
    result = dict(exe=info["fresh"][0]["exe"], processes=len(info),
                  actions=sum(r["actions"] for r, _ in info.values()),
                  screens=sum(len(r["screens"]) for r, _ in info.values()),
                  protocols=6, addressed_interfaces=8, counter_samples=480, independent_domains=8,
                  policy_matches=1, internet_confirmations=0, matched_routes_v4=7, tied=2,
                  matched_routes_v6=2, filtered_rows=5, csv_values=total, pages=pages)
    (output / "summary.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print("PASS", json.dumps(result))


if __name__ == "__main__":
    main(*(Path(v) for v in sys.argv[1:]))

