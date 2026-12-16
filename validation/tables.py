"""Independent, read-only exchange checks. No office application or macros needed."""
import json, csv, sys, zipfile, re
from pathlib import Path
import openpyxl

root = Path(sys.argv[1])
tables = json.loads((root / "tables.json").read_text(encoding="utf-8"))
book_path = root / ("DEMO-Rejestr.xlsx" if "--demo" in sys.argv else "Rejestr.xlsx")
wb = openpyxl.load_workbook(book_path, read_only=True, data_only=False)
checked = 0
used=set()
for n, table in enumerate(tables):
    ws = wb.worksheets[n]
    base = " ".join(re.sub(r"[\[\]*/\\:?']", " ", table["name"]).split())[:30]
    if not base or base.lower()=="history": base="Rejestr"
    title=base
    i=2
    while title.lower() in used:
        title=base[:25]+' '+str(i)
        i+=1
    used.add(title.lower())
    assert ws.title==title,(ws.title,title)
    rows = ws.iter_rows(min_row=5, min_col=2, max_col=len(table["keys"]) + 1, max_row=len(table["rows"]) + 5)
    assert [c.value for c in next(rows)] == table["keys"], ws.title
    for i, wanted in enumerate(table["rows"], 6):
        actual = next(rows)
        assert all(c.data_type != "f" for c in actual), (ws.title, i, "formula")
        values = ["" if c.value is None else str(c.value) for c in actual]
        assert values == wanted, (ws.title, i, [(a,b) for a,b in zip(values,wanted) if a != b][:3])
        checked += len(wanted)
assert wb["Słownik pól"].max_row >= 5 + len(tables[0]["keys"])
print(f"openpyxl {openpyxl.__version__}, {len(wb.sheetnames)} sheets, {checked} cells matched")
wb.close()
with zipfile.ZipFile(book_path) as book:
    for s in book.namelist():
        if s.endswith(".xml") and s.startswith("xl/worksheets/"):
            data = book.read(s)
            assert not re.search(rb"<f\b", data), s
            assert b'autoFilter' in data and b'view' in data.lower() and b'pane' in data
        if s.endswith(".rels"):
            assert b'TargetMode="External"' not in book.read(s)
        if s.startswith('docProps'):
            assert not any(w in book.read(s).lower() for w in (b'nexora',b'xlsxwriter',b'c:\\')), s
if "--demo" in sys.argv: sys.exit(0)
for name, delim, bom in [("PL.csv", ";", True), ("EN.csv", ",", False)]:
    path=root / name
    assert path.read_bytes().startswith(b"\xef\xbb\xbf") == bom
    with path.open(encoding="utf-8-sig",newline="") as f:
        reader = csv.reader(f, delimiter=delim, strict=True)
        assert next(reader) == tables[0]["keys"]
        rows = list(reader)
        assert len(rows) == len(tables[0]["rows"])
        for i, (row, want) in enumerate(zip(rows, tables[0]["rows"]), 2):
            for value, expected in zip(row, want):
                assert not value.lstrip().startswith(tuple("=+-@＝＋－＠")), (name, i, "formula")
                esc = expected.startswith(("'","\t","\r","\n")) or expected.lstrip().startswith(tuple("=+-@＝＋－＠"))
                assert value == ("'" if esc else "") + expected, (name, i, value, expected)
    print(f"{name} passed for {len(rows)} rows, {len(tables[0]['keys'])} columns")

