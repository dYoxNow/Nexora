"""Read stored editions independently of the GUI or Rust. DEMO only."""
from portable import read, main_path, sha, json, zlib, Path
from pypdf import PdfReader
import pypdfium2 as pdfium
from printed import compare
import csv, io, re, sys, zipfile
import openpyxl

def original(file,meta,parts):
    pdf=file.read_bytes()
    assert pdf==parts["blob"][meta["pdf"]] and sha(pdf)==meta["pdf"]
    reader=PdfReader(io.BytesIO(pdf))
    assert not reader.metadata
    model=json.loads(zlib.decompress(parts["blob"][meta["model"]]))
    assert model["sha256"]==meta["pdf"] and len(reader.pages)==len(model["pages"])>0
    assert all(abs(page.mediabox.width-float(spec["width"]))<.02 and abs(page.mediabox.height-float(spec["height"]))<.02 for page,spec in zip(reader.pages,model["pages"]))
    return reader,model

def check_print(root,p,items):
    files=root/"Outputs"
    ref=next(files.glob("DEMO-SUM*.pdf"))
    meta=next(r for r in p["reports"] if r["kind"]=="SUM" and r["approved"])
    reader,model=original(ref,meta,items)
    printed=next(files.glob("GDI-*.pdf"))
    actual=PdfReader(printed)
    assert len(actual.pages)==1 and printed.name=="GDI-001-001.pdf"
    pages=[]
    for path in (ref,printed):
        doc=pdfium.PdfDocument(path)
        pages.append(doc[0].render(scale=1.5).to_pil().copy())
        doc.close()
    mae,ratio=compare(*pages,True)
    assert mae<5 and .93<ratio<1.07
    return {"pdf_pages":len(reader.pages),"metadata_free":True,"grey_mae":mae,"ink_ratio":ratio,
            "matches_archive":True,"driver_added_author":bool((actual.metadata or {}).get("/Author"))}

def revisions(root,p,items,restart):
    r=sorted([r for r in p["reports"] if r["kind"]=="TECH"],key=lambda r:r["revision"])
    assert [a["revision"] for a in r]==[1,2,3],[(a["kind"],a["revision"]) for a in p["reports"]]
    assert [a["approved"] for a in r]==[False,True,False]
    assert r[1]["approved_by"]==p["author"] and r[1]["approved_at"]>0
    assert len({a["pdf"]for a in r})==len({a["model"]for a in r})==len({a["id"]for a in r})==3
    assert len({a["snapshot"]for a in r})==1 and items["snapshot"][r[1]["snapshot"]]["approved"]
    doc=[]
    for m in r:
        e=json.loads(zlib.decompress(items["blob"][m["model"]]))
        d=e["document"]
        assert d["kind"]=="Technical" and d["revision"]==m["revision"] and d["number"]==m["number"]
        doc.append(d)
    assert [d["sheet"]for d in doc]==["Landscape","Portrait","Landscape"]
    assert [bool(d["graph"]) for d in doc]==[True,False,True]
    assert doc[0]["sections"]==doc[2]["sections"]
    assert doc[1]["sections"]==[s for s in doc[0]["sections"] if s["required"]]
    assert 0<len(doc[1]["sections"])<len(doc[2]["sections"])
    paths=[next((root/"Outputs").glob("DEMO-TECH*R02.pdf"))]
    if restart:
        paths.append(max(root.glob("Restart-*/Outputs/DEMO-TECH*R02.pdf"),key=lambda path:path.stat().st_mtime_ns))
    for file in paths:
        original(file,r[1],items)
    return {"revisions":len(r),"sections":[len(d["sections"]) for d in doc],"approved":2,"originals_compared":len(paths),"sha256":r[1]["pdf"]}

def exports(root,p,items):
    out=root/"Outputs"
    assert len(list(out.iterdir()))==6
    m=next(r for r in p["reports"] if r["kind"]=="INV")
    reader,model=original(next(out.glob("*.pdf")),m,items)
    d=model["document"]
    assert d==json.loads(next(out.glob("*.json")).read_bytes())
    assert d["title"]=="Informacja dla inwestora" and d["site"]=="Obiekt 01" and not d["logo"]
    table=d["sections"][1]
    nodes=d["graph"]["nodes"]
    assert len(nodes)==82 and len(table["rows"])==36
    assert all(node["name"].startswith("A-") for node in nodes.values())
    assert all(not ref for s in d["sections"]for ref in s["refs"])
    assert [[nodes[e["a"]]["name"],nodes[e["b"]]["name"]]for e in d["graph"]["links"]]==[t[:2]for t in table["rows"]]
    html=next(out.glob("*.html")).read_text(encoding="utf-8")
    assert "Content-Security-Policy" in html and "<script" not in html.lower() and "<svg" in html
    assert all(v in html for r in table["rows"] for v in r)
    sheets=next(out.glob("*.xlsx"))
    book=openpyxl.load_workbook(sheets,read_only=True)
    assert len(book.worksheets)==3
    data=[list(row[1:]) for row in book.worksheets[-1].values]
    assert data[4]==table["heads"] and data[5:]==table["rows"]
    book.close()
    with zipfile.ZipFile(sheets)as z:
        xml="".join(z.read(f).decode()for f in z.namelist()if f.endswith(".xml"))
    csv_text=[];converted=[]
    for f in out.glob("*.csv"):
        csv_text.append(f.read_text(encoding="utf-8-sig"))
        plain=f.stem.endswith("-UTF8")
        assert f.read_bytes().startswith(b"\xef\xbb\xbf")!=plain
        converted.append(list(csv.reader(io.StringIO(csv_text[-1]),delimiter="," if plain else ";")))
    assert converted[0]==converted[1]
    facts=[row[2:] for row in converted[0] if row[1]==table["title"]]
    assert facts==[[str(i+1),h,v]for i,row in enumerate(table["rows"])for h,v in zip(table["heads"],row)]
    texts=[json.dumps(d,ensure_ascii=False),xml,html,*csv_text,"\n".join(page.extract_text()for page in reader.pages)]
    forbidden=[p["site"],p["author"],p["id"],*items["asset"].keys()]
    for a in items["asset"].values():
        forbidden.extend(a["data"].get(k,"")for k in ("mac","ip","serial","name"))
    for s in texts:
        assert not any(term in s for term in forbidden if len(term)>5)
        assert not re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|(?i:\b(?:[a-f0-9]{2}[:-]){5}[a-f0-9]{2}\b)",s)
    return {"formats":len(texts),"pages":len(reader.pages),"aliases":len(nodes),"verified_links":len(facts)//3,"archive_pdf_identical":True,"personal_markers":0}

if __name__=="__main__":
    root=Path(sys.argv[1])
    p,parts,m=read(main_path(root))
    assert p["demo"] and m["purpose"]=="Project"
    case=sys.argv[2]
    result={"print":check_print,"revisions":lambda *x:revisions(*x,False),"reopen":lambda *x:revisions(*x,True),"exports":exports}[case](root,p,parts)
    print(json.dumps({case:result}))

