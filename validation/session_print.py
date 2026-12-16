"""Compare DEMO virtual print to the corresponding page of the original report."""
import json
from pathlib import Path
import re
import sys

import pypdfium2 as pdfium
from pypdf import PdfReader

from portable import main_path, read, sha
from printed import compare


def page(path, number):
    doc = pdfium.PdfDocument(path)
    try:
        return doc[number].render(scale=1.5).to_pil().copy()
    finally:
        doc.close()


def check(root):
    reports = list((root / "Outputs").glob("*.pdf"))
    printed, = [f for f in reports if f.name.startswith("GDI-")]
    report, = [f for f in reports if f != printed]
    numbers = re.fullmatch(r"GDI-(\d+)-(\d+)\.pdf", printed.name)
    first, last = map(int, numbers.groups())
    assert first == last and 1 <= first <= len(PdfReader(report).pages)
    assert len(PdfReader(printed).pages) == 1
    project, data, _ = read(main_path(root))
    digest = sha(report.read_bytes())
    assert project["demo"] and any(r["pdf"] == digest for r in project["reports"])
    assert data["blob"][digest] == report.read_bytes()
    model, rendered = page(report, first - 1), page(printed, 0)
    mae, ratio = compare(model, rendered, True)
    rendered.save(root / "Outputs" / "sample.png")
    assert mae < 7 and 0.8 < ratio < 1.2
    return dict(page=first, original=True, greyscale=True, average_error=mae, ink_ratio=ratio)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run acceptance checks without -O")
    folder = Path(sys.argv[1])
    summary = json.dumps(check(folder))
    with (folder / "independent.json").open("x", encoding="utf-8") as file:
        file.write(summary)
    print(summary)
