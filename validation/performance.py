"""Independent, read-only accounting of the offline performance suite.
The *.json results refer only to synthetic assets and controlled settings.
"""
from portable import Path, sha, json, read
import argparse, csv, math, statistics, uuid, xml.etree.ElementTree as ET
from collections import defaultdict

def table(path, sep):
    with path.open(encoding="utf-8-sig", newline="") as src:
        return list(csv.DictReader(src, delimiter=sep, strict=True))

def dataset(folder):
    folder=Path(folder)
    stats=json.loads((folder/"performance.json").read_bytes())
    n=stats["assets"]
    m=max(0,n-1)
    assert 0<=n<=10000 and stats["links"]==m
    seed=uuid.UUID('64656d6f-2d70-4572-8601-000000000001')
    key=lambda kind,i:str(uuid.uuid5(seed,f"{kind}/{i}"))
    assert stats["input_assets"]==sha((folder/"assets.csv").read_bytes())
    assert stats["input_links"]==sha((folder/"links.csv").read_bytes())
    assert stats["graph_sha"]==sha((folder/"Map.graphml").read_bytes())
    p,d,manifest=read(folder/"Workload-DEMO.nexora")
    assert p["demo"] and p["id"]==str(seed) and manifest["purpose"]=="Project"
    assert len(d["asset"])==n and len(d["record"])==m
    assert len(p["data"]["sources"])==(n>0)+(m>0)
    for s in p["data"]["sources"].values():
        assert s["complete"] and s["domain"]=="DEMO-LAB"
        assert s["sha256"]==sha((folder/s["name"]).read_bytes())
    inputs=table(folder/"assets.csv",";")
    links=table(folder/"links.csv",";")
    exported=table(folder/"Inventory.csv",",")
    assert len(inputs)==len(exported)==n and len(links)==m
    export_index={a["uuid"]:a for a in exported}
    assert d["asset"].keys()==export_index.keys()
    for i,src in enumerate(inputs):
        ident=src["uuid"]
        assert ident==key("asset",i)
        a=d["asset"][ident]
        assert a["domain"]=="DEMO-LAB" and not a["approved"] and a["rev"]==1
        e=export_index[ident]
        assert e["ot_schema"]=="OTREG1" and e["domain"]==a["domain"] and e["revision"]=="1"
        assert int(e["ot_updated"])==a["updated"] and e["ot_author"]==a["author"]
        for field,value in src.items():
            if field=="uuid":
                continue
            o,=a["observations"][field]
            assert o["value"]==value and o["at"]==1700000000000
            assert p["data"]["sources"][o["source"]]["kind"]=="asset"
            assert field=="at" or e[field]==value
        assert e["serial"]==f"00{i:06}" and e["ip"]==f"2001:db8:1::{i+1:x}"
        assert e["station"]==f"S-{i//20:03}"
    for i,link in enumerate(links,1):
        parent=i-i%20 if i%20 else ((i//20-1)//4)*20
        assert link["uuid"]==key("link",i)
        assert link["from"]==key("asset",parent) and link["to"]==key("asset",i)
        r=d["record"][link["uuid"]]
        assert r["section"]=="cable" and not r["approved"]
        assert r["data"]=={k:v for k,v in link.items() if k!="uuid"}
    graph=ET.parse(folder/"Map.graphml").getroot()
    nodes,edges=graph.findall(".//{*}node"),graph.findall(".//{*}edge")
    assert len(nodes)==n and len(edges)==m
    positions=set()
    assert {node.attrib["id"][1:] for node in nodes}==d["asset"].keys()
    assert {edge.attrib["id"][1:] for edge in edges}==d["record"].keys()
    for node in nodes:
        ident=node.attrib["id"][1:]
        meta={t.attrib["key"]:t.text for t in node}
        x,y=float(meta['x']),float(meta['y'])
        assert math.isfinite(x) and math.isfinite(y) and (x,y) not in positions
        positions.add((x,y))
        assert meta["name"]==export_index[ident]["name"] and meta["role"]==export_index[ident]["role"]
    for e in edges:
        ident=e.attrib["id"][1:]
        r=d["record"][ident]["data"]
        tags={t.attrib["key"]:t.text for t in e}
        assert e.attrib["source"]=="n"+r["from"] and e.attrib["target"]=="n"+r["to"]
        assert tags["port_a"]==r["port_a"] and tags["port_b"]==r["port_b"]
        assert tags["confidence"]=="Nieustalone" and tags["kind"]=="cable"
        assert ident in tags["evidence"]
    signature=(stats['input_assets'],stats['input_links'],stats['graph_sha'])
    return {"size":n, "links":m, "cells":13*n, "signature":signature}

def p95(sample):
    return sorted(sample)[math.ceil(.95*len(sample))-1]

def result(path,n,nodes,frames,idle):
    gui=json.loads(path.read_bytes())
    assert gui["error"] is None
    samples=gui["metrics"]
    assert samples["home_assets"]==n
    assert samples["home_presented"]["age_ms"]>=samples["home_ui"]["age_ms"]>0
    rest,=samples["idle"]
    assert rest["duration_ms"]>=idle and rest["after"]["private_bytes"]>0 and rest["after"]["working_set"]>0
    assert rest["cpu_ms"]>=0 and rest["frames"]>0
    row={
        "start_ms":samples["first_presented"]["age_ms"],
        "home_ms":samples["home_presented"]["age_ms"],
        "idle_core_pct":100*rest["cpu_ms"]/rest["duration_ms"],
        "idle_ws_bytes":rest["after"]["working_set"],
        "idle_private_bytes":rest["after"]["private_bytes"],
        "peak_ws_bytes":gui["peak_working_set"],
        "idle_frames":rest["frames"]
    }
    if n==0:
        assert not samples["pan"]
        return row,[]
    pan,=samples["pan"]
    assert pan["expected"]==frames and pan["moves"]>=frames-3 and pan["distance_px"]>2*frames
    assert pan["begin"]["original_nodes"]==n and pan["begin"]["displayed_nodes"]==nodes
    assert pan["end"]["displayed_nodes"]==nodes and not pan["end"]["panning"]
    assert pan["begin"]["displayed_links"]==nodes-1
    times=pan["frame_ms"]
    assert len(times)==pan["moves"]-12 and min(times)>0
    return row,times

def metrics(values):
    return {"n": len(values),"min":min(values),"median":statistics.median(values),"p95":p95(values),"max":max(values)}

def series(root):
    cfg=json.loads((root/"config.json").read_bytes())
    system=json.loads((root/"system.json").read_bytes())
    assert cfg["group_above"]==500 and cfg["schema"]==1
    matches, hardware = {}, {}
    batches=defaultdict(lambda:defaultdict(list))
    raw=[]
    for trial in range(1,cfg["trials"]+1):
        for size in cfg['counts']:
            for name in cfg["order"]:
                prefix=f"{trial:02}-{size:05}-{name}"
                pair=root/prefix
                report=json.loads((pair/"run.json").read_bytes())
                batch=json.loads((pair/"batch"/"performance.json").read_bytes())
                assert report["trial"]==trial and report["size"]==batch["assets"]==size
                assert report["renderer"]==name and report["sha256"]==cfg["binaries"][name]["sha256"]
                proof=dataset(pair/"batch")
                assert proof["signature"]==matches.setdefault(size,proof["signature"])
                assert sha((pair/"batch"/"Workload-DEMO.nexora").read_bytes())==sha((pair/"window"/"Inputs"/"Workload-DEMO.nexora").read_bytes())
                key=f"{name}-{size:05}"
                b=batches[key]
                for step in ("import_ms","graph_ms","layout_ms","aggregate_ms","csv_ms","graphml_ms","save_ms","reload_ms"):
                    b[step].append(batch[step])
                runs={}
                for mode in ("fresh","warm"):
                    assert report[mode]["Exit"]==0 and report["batch"]["Exit"]==0
                    path=pair/(mode+".json")
                    gui=json.loads(path.read_bytes())
                    assert gui["renderer"]==hardware.setdefault(name,gui["renderer"])
                    assert name!="igpu" or "IntegratedGpu" in gui["renderer"]
                    expected=size if size<=cfg["group_above"] else batch["grouped_nodes"]
                    assert expected==(size if size<=500 else math.ceil(size/20))
                    fields,frames=result(path,size,expected,cfg["frames"],cfg["idle_ms"])
                    for label,value in fields.items():
                        b[mode+"_"+label].append(value)
                    if frames:
                        b["frame_ms"].extend(frames)
                        b["single_run_frame_p95"].append(p95(frames))
                    runs[mode]={k:v for k,v in gui.items() if k not in ("actions","error")}
                raw.append({"run":report,"batch":batch,"gui":runs})
                print(prefix,"PASS",flush=True)
    return {
        "config":cfg, "machine":system, "renderer":hardware,
        "summary":{name:{k:metrics(vals) for k,vals in col.items()} for name,col in sorted(batches.items())},
        "signatures":matches,"raw":raw
    }

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("folder",type=Path)
    parser.add_argument("--series",action="store_true")
    parser.add_argument("--out",type=Path)
    args=parser.parse_args()
    if args.series:
        data=series(args.folder)
        if args.out:
            with args.out.open("x",encoding="utf-8") as f:
                json.dump(data,f,ensure_ascii=False,indent=2)
        print(f"{len(data['raw'])} batches and {2*len(data['raw'])} process launches verified")
        return

    print(json.dumps(dataset(args.folder)))


if __name__=="__main__":
    main()
