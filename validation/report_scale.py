"""Independent acceptance of the offline 0/1/10000 suites. Synthetic data only."""
import argparse, csv, gc, hashlib, json, math, sys, time, zlib
from pathlib import Path
from collections import Counter
import pypdfium2 as pdfium
from PIL import Image,ImageChops,ImageStat,ImageFilter
from portable import read,sha
from performance import dataset,table
from editions import review,FORBID,compact

CODES="SUM INV TECH REG MAP SVC CFG RISK KSC DIFF ACC PLAN LIFE PORT STD RTR WAN REQ".split()
def expectations(root,kind,doc,assets,links):
    n=len(assets)
    assert doc["demo"] and doc["version"]==1
    assert doc["stats"]==[["Wpisy rejestru",str(n) if n else "Brak danych"],["Kable potwierdzone","Brak danych"],["Źródła plikowe",str(int(n>0)+int(n>1))]]
    sections={s["title"]:s for s in doc["sections"]}
    assert "Zakres i podstawa wniosków" in sections
    assert len(sections)==len(doc["sections"])
    if kind in ("INV","KSC"):
        raw=(root/kind/"document.json").read_text("utf8")
        assert doc["site"]=="Obiekt 01" and doc["author"]=="Zespół audytu"
        for text in ["2001:db8:",'"O&M"',"Żółkiewskiego","badanie liczności","Zespół testowy","Rozdzielnia Łódź","DEMO-LAB","S-000","M-0"]:
            assert text not in raw,(kind,text)
        assert not any(i for s in sections.values() for i in s["refs"])
    if kind in ("TECH","REG","LIFE"):
        name="Gwarancja i cykl wsparcia" if kind=="LIFE" else "Rejestr urządzeń"
        rows=sections.get(name,{}).get("rows",[])
        refs=sections.get(name,{}).get("refs",[])
        assert len(rows)==len(refs)==n and set(refs)==assets.keys(),(kind,len(refs))
        for ident,row in zip(refs,rows):
            a=assets[ident]
            if kind=="LIFE":
                expected=[a["name"],a["firmware"],"","","",""]
            else:
                expected=[ident[:8],a["name"]+"\n"+a["role"],a["vendor"]+" "+a["model"],a["ip"],a["station"]+" "+a["cabinet"],"1"]
            assert row==expected,(kind,ident,row,expected)
    if kind in ("TECH","MAP"):
        loc=sections.get("Dlaczego ten link?",{})
        rows,refs=loc.get("rows",[]),loc.get("refs",[])
        assert len(rows)==len(refs)==len(links) and set(refs)==links.keys()
        for ident,row in zip(refs,rows):
            e=links[ident]
            assert row[:4]==[assets[e["from"]]["name"]+" "+e["port_a"],assets[e["to"]]["name"]+" "+e["port_b"],"cable","Nieustalone"],row
    graph=doc["graph"]
    if kind in ("MAP","ACC","TECH"):
        assert graph is not None
        assert graph["nodes"].keys()==assets.keys()==doc["positions"].keys()
        assert len(set(map(tuple,doc["positions"].values())))==n
        assert len(graph["links"])==len(links)
        assert {e["id"] for e in graph["links"]}==links.keys()
        for e in graph["links"]:
            expected=links[e["id"]]
            assert e["confidence"]=="Unknown" and e["domain"]=="DEMO-LAB"
            for k,raw in (("a","from"),("b","to"),("port_a","port_a"),("port_b","port_b")):
                assert e[k]==expected[raw]
    elif kind=="INV":
        assert not graph["links"] and not graph["nodes"].keys() & assets.keys()
        assert {v["name"] for v in graph["nodes"].values()}=={f"A-{i+1:0{max(len(str(n)),3)}d}" for i in range(n)}
    else:assert graph is None

def saved(root,meta,summary,blob,assets,links):
    k=meta["kind"]
    path=root/k
    document=json.loads(zlib.decompress(blob[meta["model"]]))
    assert document["document"]==json.loads((path/"document.json").read_bytes())
    assert document["pages"]==json.loads((path/"pages.json").read_bytes())
    assert document["sha256"]==meta["pdf"]==summary["sha256"]
    assert summary["model"]==meta["model"] and summary["id"]==meta["id"]
    assert meta["number"]==summary["number"]==document["document"]["number"]
    assert meta["revision"]==1 and not meta["approved"]
    assert (path/"document.pdf").read_bytes()==blob[meta["pdf"]]
    assert len(document["pages"])==summary["rendered_pages"]==summary["pages"]
    assert sum(len(s["rows"]) for s in document["document"]["sections"])==summary["rows"]
    expectations(root,k,document["document"],assets,links)
    for i,p in enumerate(document["pages"]):
        texts=[op["Text"] for op in p["ops"] if "Text" in op]
        if p["heading"]=="Mapa" and len(assets)==10000:
            assert any(t["s"].startswith("Rozmieszczenie węzłów") for t in texts)
            bins=[int(t["s"]) for t in texts if 55<=t["x"]<823 and 148<=t["y"]<724 and t["s"].isdigit()]
            assert 0<len(bins)<=24*18 and sum(bins)==10000,(k,len(bins),sum(bins))
        assert len(texts)>3 and any("DEMO" in t["s"] for t in texts)
        assert any(t["s"]==f"{i+1}   /   {len(document['pages'])}" for t in texts)
        for t in texts:
            assert 0<=t["x"]<=p["width"] and 0<=t["y"]<=p["height"] and 0<t["pt"]<=64
            assert not FORBID.search(t["s"]) and "\ufffd" not in t["s"]
    return len(document["pages"])

def render(path,scale,n):
    # Every page in a second implementation. Full images retained for short
    # documents and a deterministic sample of the long stress documents.
    doc=pdfium.PdfDocument(path/"document.pdf")
    stats=[]
    try:
        assert len(doc)==n
        for i in range(n):
            page=doc[i]
            frame=page.render(scale=scale)
            bitmap=frame.to_pil().convert("RGB")
            frame.close()
            page.close()
            with Image.open(path/f"view-{i+1:03}.png") as file:
                preview=file.convert("RGB")
            assert bitmap.size==preview.size,(path.name,i,bitmap.size,preview.size)
            diff=ImageChops.difference(preview.filter(ImageFilter.GaussianBlur(1)),bitmap.filter(ImageFilter.GaussianBlur(1)))
            mae=sum(ImageStat.Stat(diff).mean)/3
            gray=bitmap.convert("L")
            paint=gray.histogram()
            dense=sum(paint[:220])
            assert dense>200 and mae<5,(path.name,i,dense,mae)
            if n<=60 or i in (0,1,2,n-2,n-1) or i%200==0:
                bitmap.save(path/f"pdf-{i+1:03}.png")
                gray.thumbnail((780,780))
                gray.save(path/f"gray-{i+1:03}.png")
            stats.append({"page":i+1,"mae":round(mae,5),"dark":dense})
    finally:doc.close()
    (path/"pixel-review.json").write_text(json.dumps(stats),encoding="utf-8")
    return max(s["mae"] for s in stats)

def validate(root,subset=None,resume=False):
    started=time.monotonic()
    stats=json.loads((root/"editions.json").read_bytes())
    machine=json.loads((root/"measure.json").read_bytes())
    n=stats["assets"]
    assert n==machine["assets"]
    raw=dataset(root)
    p,d,_=read(root/"Reports-DEMO.nexora")
    assert len(d["asset"])==n and len(d["record"])==max(0,n-1)
    assert len(d["snapshot"])==1 and stats["snapshot"] in d["snapshot"]
    snap=d["snapshot"][stats["snapshot"]]
    assert snap["register"]["assets"]==d["asset"] and snap["register"]["records"]==d["record"]
    assert snap["incomplete"] and not snap["approved"] and p["demo"]
    assets={a["uuid"]:a for a in table(root/"assets.csv",";")}
    links={r["uuid"]:r for r in table(root/"links.csv",";")}
    results={item["kind"]:item for item in stats["editions"]}
    reports={r["kind"]:r for r in p["reports"]}
    assert len(p["reports"])==len(CODES) and results.keys()==reports.keys()==set(CODES)
    assert sum(item["pages"] for item in results.values())==machine["pages"]
    assert all(r["snapshot"]==stats["snapshot"] for r in p["reports"])
    blob=d["blob"]
    del snap,p,d
    gc.collect()
    print("Validated SQLite, CSV source, GraphML and 18 stored publications for",n,"assets",flush=True)
    records=[]
    for k in sorted(subset or CODES,key=lambda x:results[x]["pages"]):
        path=root/k
        progress=path/"validated.json"
        identity=reports[k]["pdf"]
        if resume and progress.is_file():
            last=json.loads(progress.read_bytes())
            assert last["pdf"]==identity and last["exe"]==machine["executable"]
            records.append(last)
            continue
        pages=saved(root,reports[k],results[k],blob,assets,links)
        gc.collect()
        report=review(path)
        assert report["pages"]==pages and report["pdf"]==identity
        gc.collect()
        mae=render(path,stats["scale"],pages)
        report.update(mae=mae,exe=machine["executable"],stored_pages=pages)
        progress.write_text(json.dumps(report,indent=2),encoding="utf-8")
        records.append(report)
        print(k,pages,"pages matched. MAE max",mae,flush=True)
        gc.collect()
    if subset:return
    assert len(records)==len(CODES)
    summary=dict(assets=n,templates=len(records),pages=sum(r["pages"] for r in records),cells=sum(r["values"] for r in records),max_mae=max(r["mae"] for r in records),seconds=round(time.monotonic()-started,1),exe=machine["executable"])
    (root/"summary.json").write_text(json.dumps(summary,indent=2),encoding="utf-8")
    print("PASS",summary,flush=True)

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("folders",nargs="+",type=Path)
    parser.add_argument("--resume",action="store_true")
    parser.add_argument("--codes",nargs="*",choices=CODES)
    args=parser.parse_args()
    for folder in args.folders: validate(folder,args.codes,args.resume)
