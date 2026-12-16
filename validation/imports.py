"""Independent checks for GUI source import and persistence in isolated validation roots."""
from pathlib import Path
import json, sys, csv
from portable import main_path, read, sha

def profile(root):
    file,=(root/"Machine"/"Profiles").glob("*")
    return json.loads(file.read_bytes())

def verify(folder,case):
    root=Path(folder)
    p,b,_=read(main_path(root))
    assert p["name"]=="Badanie syntetyczne"
    f,=(root/"Inputs").glob("*")
    source,=p["data"]["sources"].values()
    assert source["sha256"]==sha(f.read_bytes())
    db=b["record"]
    def rows(kind):
        return [r for r in db.values() if r["section"]==kind]
    if case.startswith("pc_"):
        cap,=rows("capture")
        s=cap["data"]
        assert all(r["source"]==source["id"] and r["data"]["window"]==s["window"] for r in db.values())
        timeline=sorted(x for r in rows("traffic_series") for x in json.loads(r["data"]["series"]))
        assert sum(v[0] for _,v in timeline)==int(s["count"])
        assert sum(v[1] for _,v in timeline)==int(s["captured"])
        assert sum(v[2] for _,v in timeline)==int(s["broadcast"])
        assert sum(v[3] for _,v in timeline)==int(s["multicast"])
        assert not b["blob"]
        assert "canary" not in json.dumps(b).lower()
        assert len(rows("lldp"))==1
        if case=="pc_scope":
            assert len(db)==3 and len(rows("arp"))==0 and len(rows("flow"))==0
            assert s["interface_id"]=="2/0" and s["ts_unit"]=="1024"
            assert s["first"]=="12500" and s["last"]=="12500" and s["short"]=="1"
            assert s["vlan"]=="25" and s["volume"]=="83" and s["captured"]=="43"
            assert rows("lldp")[0]["data"]["port_b"]=="P7"
            item,=profile(root)["assigned"]
            key,=item["mapping"]["interfaces"]
            assert item["enabled"] and key=={"section":2,"interface":0,"unit":1024,"link":1,"label":"PCAPNG"}
        elif case=="pc_import":
            assert len(db)==10 and len(rows("arp"))==3 and len(rows("flow"))==4
            assert s["count"]=="9" and s["duration_ms"]=="8000"
            assert s["volume"]=="563" and s["captured"]=="563"
            assert all(s[k]=="1" for k in ("rst","repeat","lldp","arp_query","arp_reply","dns_query","dns_reply","dns_error","na"))
            assert s["ns"]=="0" and not profile(root)["assigned"]
        else: raise ValueError(case)
    elif case=="select_column":
        with f.open(encoding="utf-8-sig",newline="") as stream:
            src=list(csv.DictReader(stream,delimiter=";"))
        assert len(src)==len(b["asset"])==2
        for line in src:
            a,=[v for v in b["asset"].values() if v["observations"]["name"][-1]["value"]==line["Nazwa"]]
            for k,field in [("site","Lokalizacja"),("Numer","Numer"),("Numer seryjny","Numer seryjny")]:
                assert a["observations"][k][-1]["value"]==line[field]
        assert json.loads(profile(root)["mapping"]["Teren"])["columns"]["Lokalizacja"]=="site"
    elif case=="spreadsheet_import":
        import openpyxl
        book=openpyxl.load_workbook(f,read_only=True)
        try:
            values=list(book.worksheets[0].values)
            assert len(rows("check"))==5 and len(values)==10
            for line in values[5:]:
                rec=dict(zip(values[4][1:],line[1:],strict=True))
                r=db[rec["uuid"]]
                assert r["section"]=="check" and not r["approved"]
                for k,v in r["data"].items():
                    if v: assert rec[k]==v
        finally:
            book.close()
    else: raise ValueError(case)
    print(json.dumps({"case":case,"revision":p["revision"],"rows":len(db)+len(b["asset"]),"status":"PASS"}))

if __name__=="__main__":
    verify(*sys.argv[1:])
