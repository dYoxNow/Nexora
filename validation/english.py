"""Verify the asset, frozen audit and exact exported document across the English workflow."""
import json
from pathlib import Path
import sys
import zlib

from pypdf import PdfReader

from profiles import checked, controls, enabled, receipts


def check(root):
    cases = receipts(root)
    assert set(cases) == {"site_en", "site_en_again"}
    first = cases["site_en"][1]
    reopened = cases["site_en_again"][1]
    for label in ("View results", "Review gaps", "Open report"):
        enabled(first, "review", label)
    assert any("Meter EN-0001" in w["label"] for w in controls(reopened, "filtered"))
    project, settings, snapshots, blocks = checked(root)
    assert project["demo"] and settings["profile"] == "Quick" and len(snapshots) == 4
    last = snapshots[-1]
    assert not last["incomplete"] and last["profile"] == "Quick"
    asset, = [a for a in blocks["asset"].values() if a["data"]["name"] == "Meter EN-0001"]
    assert asset["data"]["role"] == "plc" and asset["domain"] == "DEMO-SITE-EN"
    assert asset["id"] in last["register"]["assets"]
    assert asset["id"] not in snapshots[-2]["register"]["assets"]
    report, = [r for r in project["reports"] if r["snapshot"] == last["id"]]
    exported, = (root / "Outputs").glob("*.pdf")
    assert report["kind"] == "SUM" and exported.read_bytes() == blocks["blob"][report["pdf"]]
    archive = json.loads(zlib.decompress(blocks["blob"][report["model"]]))
    pages = len(PdfReader(exported).pages)
    assert pages == len(archive["pages"]) >= 2
    return dict(binary=cases["site_en"][0]["exe"], assets=len(blocks["asset"]),
                snapshots=len(snapshots), pages=pages, original=True, persisted=True)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run acceptance checks without -O")
    root = Path(sys.argv[1])
    output = json.dumps(check(root))
    with (root / "independent.json").open("x", encoding="utf-8") as file:
        file.write(output)
    print(output)
