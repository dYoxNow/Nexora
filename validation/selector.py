"""Independent checks for one physical Ethernet, no active network tests."""
import json
import re
import sys
import uuid
from pathlib import Path
from profiles import checked, controls, documents, enabled, receipts, sha


def counts(root, shot):
    entries = [item["label"] for item in controls(root, shot)]
    count, = [re.fullmatch(r"Wybrano (\d+) / (\d+)", row) for row in entries if row.startswith("Wybrano ")]
    selected, total = map(int, count.groups())
    hidden = [int(row.split()[-1]) for row in entries if row.startswith("Wybrane poza filtrem ")]
    assert 0 <= selected <= total and total > 0
    assert len(hidden) <= 1 and sum(hidden) <= selected
    return selected, total, sum(hidden)


def verify(root):
    reference = json.loads((root / "windows-reference.json").read_bytes())
    before = reference["before"]
    after = reference["after"]
    info = receipts(root)
    assert set(info) == {"passive_select", "passive_observe", "passive_reopen"}
    live = info["passive_observe"][1]
    later = info["passive_reopen"][1]
    p, local, snaps, blocks = checked(root)
    assert len(snaps) == len(p["reports"]) == 1
    assert not p["demo"] and not p["data"]["sources"]
    assert not local["observation_disabled"] and not p["prefs"].get("audit_stage")
    assert not list(root.rglob("*.pdf")) and not list(root.rglob("*.csv"))
    s = snaps[0]
    assert s["profile"] == local["profile"] == "Quick" and not s["register"]["sources"]
    loc = s["local"]
    a, = loc["cards"]
    key = a["guid"]
    assert a["status"] == 1 and a["kind"] == a["name"] == "Ethernet" and a["physical"]
    assert a["luid"] > 0 and a["index"] > 0 and a["addresses_ok"]
    checksum = sha(str(uuid.UUID(key)).encode("ascii"))
    for reading in (before, after):
        assert reading["guidDigest"].lower() == checksum and reading["ifIndex"] == a["index"]
        assert reading["up"] == 1
    assert before["at"] <= loc["start"] < loc["end"] <= s["cutoff"] <= after["at"]
    ms = loc["end"] - loc["start"]
    assert 59900 <= ms < 66000
    assert not loc["lost"] and loc["recorder"].startswith("Pasywny test lokalny")
    assert local["selection"] == [key] and set(loc["rates"]) == {key}
    assert loc["states"] == {key: "tylko liczniki"}
    for kind in ("neighbors", "routes", "sockets"):
        assert all(row["guid"] == key for row in loc[kind])
    rates = loc["rates"][key]
    assert len(rates) >= 55
    baseline = rates[0]["ms"] - rates[0]["span"]
    assert 0 <= baseline < 1000
    start = baseline
    for sample in rates:
        assert sample["span"] > 0 and sample["ms"] - start == sample["span"]
        assert not sample["event"] and sample["rx"] >= 0 and sample["tx"] >= 0
        start = sample["ms"]
    assert start - baseline == sum(v["span"] for v in rates)
    assert abs(ms - start) < 1000 and abs(ms - (start - baseline)) < 1000
    pages = documents(p, blocks, s, ["SUM"], False)
    shots = "initial physical shown uplink refreshed metadata empty filtered none picked selected unfiltered all listed".split()
    trials = {name: counts(root, name) for name in shots}
    assert trials["initial"][0] == 1
    hardware = before["physical"]
    for shot in ("physical", "shown", "uplink", "refreshed", "metadata", "empty", "filtered"):
        assert trials[shot][0] == hardware
    assert trials["uplink"][2] == hardware - 1
    assert trials["empty"][2] == hardware
    enabled(root, "empty", "Usuń filtry")
    assert not any(c["label"] == "Ethernet" for c in controls(root, "empty"))
    assert trials["none"][0] == 0
    for shot in ("picked", "selected", "unfiltered"):
        assert trials[shot][0] == 1 and trials[shot][-1] == 0
    assert trials["listed"][0] == trials["all"][0] > 1
    assert counts(later, "scope")[0] == 1
    # A query and checkbox no longer move the action row on either axis.
    for title in ("Zastosuj wybór", "Anuluj", "Nazwa, typ, IP lub GUID"):
        bounds = [enabled(root, shot, title) for shot in shots]
        for axis in (0, 1):
            values = [b[axis] for b in bounds]
            assert max(values)-min(values) < 2, (title, axis)
    enabled(live, "sampling", "Zakończ pomiar")
    enabled(live, "half", "Pracuj w tle")
    enabled(live, "background", "Postęp")
    enabled(live, "complete", "Zobacz wyniki")
    for folder in (live, later):
        enabled(folder, "chart", "Ethernet")
        enabled(folder, "chart", "Dane tabelaryczne")
    return dict(exe=info["passive_select"][0]["exe"], vpn_context=reference["vpnContext"],
                listed_min=min(c[1] for c in trials.values()), listed_max=max(c[1] for c in trials.values()),
                physical=hardware, active_at_choice=trials["all"][0], selected_in_audit=1,
                windows_match=True, ms=ms, valid=len(rates), neighbors=len(loc["neighbors"]),
                routes=len(loc["routes"]), sockets=len(loc["sockets"]), pages=pages,
                runs=len(info), actions=sum(r["actions"] for r, _ in info.values()),
                screens=sum(len(r["screens"]) for r, _ in info.values()))


if __name__ == "__main__":
    folder = Path(sys.argv[1])
    summary = verify(folder)
    with (folder / "validated-selector.json").open("x", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2)
    print(json.dumps(summary))
