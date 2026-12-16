"""Independently verify that removing a logo affects future snapshots only."""
from io import BytesIO
import json
from pathlib import Path
import sys

from PIL import Image, ImageChops
from pypdf import PdfReader

from portable import main_path, read, sha
from release import require, verify


def check(directory, mode):
    expected = 8 if mode == "brand_add" else 9
    receipts = [record for record in directory.rglob("receipt.json")
                if json.loads(record.read_bytes())["scenario"] == mode]
    record, = receipts
    binary = json.loads((directory / "receipt.json").read_bytes())["exe"].lower()
    verify(record, binary)
    project, data, _ = read(main_path(directory))
    require(project["demo"] and len(project["reports"]) == expected, "Report count")
    require(len(data["snapshot"]) == expected - 4, "Snapshot count")
    name = "Zespół testów • DEMO"
    organization = project["data"]["org"]
    require(organization["organization"] == name, "Organisation lost during update")
    require(bool(organization.get("logo")) == (mode == "brand_add"), "Project logo state")
    hashes = [report["pdf"] for report in project["reports"]]
    if mode == "brand_clear":
        before = json.loads((directory / "brand_add.json").read_bytes())
        require(before["exe"] == binary and hashes[:-1] == before["pdfs"], "Earlier PDFs changed")
    pages = []
    for index, report in enumerate(project["reports"][7:], start=4):
        require(report["kind"] == "SUM", "Unexpected template")
        snapshot = data["snapshot"][report["snapshot"]]
        require(snapshot["number"] == index and not snapshot["incomplete"], "Audit state")
        header = snapshot["register"]["org"]
        require(header["organization"] == name and bool(header.get("logo")) == (index == 4), "Frozen logo state")
        raw = data["blob"][report["pdf"]]
        require(sha(raw) == report["pdf"], "Stored PDF integrity")
        pdf = PdfReader(BytesIO(raw), strict=True)
        for page in pdf.pages:
            require(name in page.extract_text(), "Missing organisation")
            if index == 4:
                reference = Image.open(BytesIO(data["blob"][header["logo"]])).convert("RGB")
                picture, = page.images
                actual = picture.image.convert("RGB")
                require(actual.size == reference.size == (192, 64), "Logo size mismatch")
                require(ImageChops.difference(actual, reference).getbbox() is None, "Logo content mismatch")
            else:
                require(len(page.images) == 0, "Previous logo remains in the new PDF")
        pages.append(len(pdf.pages))
    return dict(exe=binary, mode=mode, pdfs=hashes, pages=pages, revision=project["revision"])


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run checks without -O")
    location, scenario = sys.argv[1:]
    require(scenario in ("brand_add", "brand_clear"), "Unsupported case")
    root = Path(location)
    output = check(root, scenario)
    with (root / f"{scenario}.json").open("x", encoding="utf-8", newline="\n") as out:
        json.dump(output, out, indent=2)
        out.write("\n")
    print(scenario, output["pages"], output["revision"])
