"""Verify the locally selected tunnel. Only counts and statuses on stdout."""
import json
from pathlib import Path
import sys
import uuid
import zlib

from profiles import checked, controls, documents, enabled, receipts, sha
from selector import counts


ORDER = ["tunnel_select", "tunnel_label", "tunnel_reset", "tunnel_observe", "tunnel_reload"]


def verify(root, stage):
    reference = json.loads((root / "windows-reference.json").read_bytes())
    info = receipts(root)
    assert set(info) == set(ORDER[:ORDER.index(stage) + 1])
    p, local, snaps, blocks = checked(root)
    key, = local["selection"]
    checksum = sha(str(uuid.UUID(key)).encode("ascii"))
    for reading in reference.values():
        assert reading["guidDigest"].lower() == checksum
    assert "vpn_sites" not in local
    assert not p["demo"] and not p["data"]["sources"]
    assert not any(root.rglob("*.pdf")) and not any(root.rglob("*.csv"))
    assert not local["observation_disabled"] and not p["prefs"].get("audit_stage")
    assert counts(root, "filter")[0] == counts(root, "initial")[0] == 1
    assert counts(root, "filter")[2] == 1
    assert counts(root, "none")[0] == 0
    shots = "tunnel choices l2tp sstp openvpn ssl forti ipsec shared unbound selected".split()
    for shot in shots:
        chosen, _, hidden = counts(root, shot)
        assert chosen == 1 and not hidden
    for protocol in ("L2TP/IPsec", "SSTP", "OpenVPN", "FortiClient SSL VPN", "FortiClient IPsec", "IPsec"):
        enabled(root, "choices", protocol)
    for shot in shots[2:8]:
        enabled(root, shot, "Numer sieci VPN")
    assert not any(c["label"] == "Numer sieci VPN" for c in controls(root, "shared"))
    if stage == "tunnel_label":
        assert local["vpn"] == {key: {"protocol": "open_vpn", "shared": False}}
        enabled(info[stage][1], "network", "Numer sieci VPN")
    else:
        assert not local["vpn"]
    if stage in ORDER[:3]:
        assert not snaps and not p["reports"]
        return {"stage": stage, "observations": 0, "selection": True}
    s, = snaps
    assert s["profile"] == local["profile"] == "Quick" and not s["register"]["sources"]
    loc = s["local"]
    a, = loc["cards"]
    assert a["status"] == 1 and not a["physical"] and a["addresses_ok"]
    assert a["guid"] == key and a["vpn"]["binding"] is None and a["vpn"]["site"] == 0
    assert uuid.UUID(a["vpn"]["id"]).version == 4
    for reading in reference.values():
        assert a["index"] == reading["ifIndex"] and a["if_type"] == reading["type"]
    assert reference["sampling"]["at"] <= loc["start"] < loc["end"] <= s["cutoff"] <= reference["after"]["at"]
    ms = loc["end"] - loc["start"]
    assert 59900 <= ms < 66000
    assert not loc["lost"] and loc["recorder"].startswith("Pasywny test lokalny")
    assert loc["states"] == {key: "tylko liczniki"} and set(loc["rates"]) == {key}
    for kind in ("neighbors", "routes", "sockets"):
        assert all(r["guid"] == key for r in loc[kind])
    rates = loc["rates"][key]
    assert len(rates) >= 55 and not any(v["event"] for v in rates)
    # Each counter has its own wall-clock offset within the observation.
    baseline = rates[0]["ms"] - rates[0]["span"]
    assert 0 <= baseline < 1000
    end = baseline
    for sample in rates:
        assert sample["span"] > 0 and sample["ms"] - end == sample["span"]
        assert sample["rx"] >= 0 and sample["tx"] >= 0
        end = sample["ms"]
    assert end - baseline == sum(v["span"] for v in rates)
    assert abs(ms - end) < 1000 and abs(ms - (end - baseline)) < 1000
    assert len(p["reports"]) == 1
    pages = documents(p, blocks, s, ["SUM"], False)
    model = json.loads(zlib.decompress(blocks["blob"][p["reports"][0]["model"]]))
    section, = [v for v in model["document"]["sections"] if v["title"] == "VPN i trasy tuneli"]
    row, = section["rows"]
    assert "wskazówka Windows" in row[1] and row[2] == "Osobna obserwacja"
    assert not any(r["data"].get("result") == "TARGET_ONLY" for r in s["register"]["records"].values())
    live = info["tunnel_observe"][1]
    enabled(live, "complete", "Zobacz wyniki")
    enabled(live, "tunnel", "Trasy karty")
    enabled(live, "tunnel", "Wykres karty")
    assert any(v["label"].startswith("Podaj jeden adres") for v in controls(live, "invalid"))
    assert not any(v["label"] == "Wyczyść adres" for v in controls(live, "cleared"))
    if stage == "tunnel_reload":
        later = info[stage][1]
        assert counts(later, "scope")[0] == 1
        enabled(later, "tunnel", "Trasy karty")
        assert not any(v["label"] == "Wyczyść adres" for v in controls(later, "tunnel"))
    return {"stage": stage, "exe": info["tunnel_select"][0]["exe"],
            "windows_match": True, "ms": ms, "valid": len(rates), "offset_ms": baseline, "span_ms": end - baseline,
            "neighbors": len(loc["neighbors"]), "routes": len(loc["routes"]),
            "sockets": len(loc["sockets"]), "pages": pages, "runs": len(info),
            "actions": sum(r["actions"] for r, _ in info.values()),
            "screens": sum(len(r["screens"]) for r, _ in info.values())}


if __name__ == "__main__":
    directory = Path(sys.argv[1])
    which = sys.argv[2]
    summary = verify(directory, which)
    with (directory / (which + "-verified.json")).open("x", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2)
    print(json.dumps(summary))

