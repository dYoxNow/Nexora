"""Verify the synthetic password-protected package suite using CPython only.
The single damage mode writes a new test copy and changes one authenticated byte.
"""
import json,sys,datetime
from pathlib import Path
from portable import read,sha,main_path
from preferences import B,one,CUSTOM,db_readonly,profile

NAMES=('full','anonymous','audit','checks','dated','site','selected','filtered')

def recent(root):
    outputs=[f for f in root.glob('Restart-*/Outputs') if len(list(f.glob("*.nexora*")))==len(NAMES)]
    return max(outputs,key=lambda p:p.stat().st_mtime_ns)

def packages(root):
    folder=recent(root)
    return dict(zip(NAMES,sorted(folder.glob("*.nexora*"),key=lambda f:f.stat().st_mtime_ns),strict=True))

def review(root):
    files=packages(root)
    p,d,m=read(one((root/CUSTOM).rglob('Projekt/*.nexora')),B)
    assert p["demo"] and len(d['asset'])==82 and len(p["reports"])==8 and len(d["snapshot"])==4
    a=one(a for a in d['asset'].values() if a["data"]["name"]=="Router brzegowy")
    fid=one(a["attachments"])
    evidence=p["data"]["files"][fid]
    assert evidence["restricted"]
    results={}
    for name,file in files.items():
        doc,reg,manifest=read(file,B)
        if name=='full':
            assert file.suffix=='.nexora' and manifest["purpose"]=="Project"
            assert p==doc and d==reg
        else:
            assert file.suffix=='.nexora-part'
            assert not doc["prefs"] and not doc["updates"]
            assert manifest["purpose"]==("Anonymous" if name=='anonymous' else "Selection")
        assert "OneDrive test" not in json.dumps(doc,ensure_ascii=False)
        if name=='anonymous':
            assert doc['id']!=p['id'] and not doc["history"] and not reg["blob"]
            assert len(reg["asset"])==82 and not set(d["asset"])&set(reg["asset"])
            assert {v["data"]["name"] for v in reg["asset"].values()}=={f"A-{i+1:03}" for i in range(82)}
            assert all(v["data"].keys()=={'name','role'} and v['data']['role']=="Aktywo" and v['domain']=='D-01' and not v['observations'] and not v['design'] and not v['attachments'] for v in reg["asset"].values())
            assert not doc['data']['files'] and not doc['data']['sources'] and not doc["reports"] and not reg['snapshot']
            assert len(reg["record"])==36
            for r in reg["record"].values():
                assert r["section"]=='design' and set(r['data'])=={'from','to'} and not r['approved']
                assert set(r['data'].values())<=reg['asset'].keys()
            raw=json.dumps(reg,ensure_ascii=False)
            assert all(marker not in raw for marker in (p['site'],p['name'],p['author'],p['id'],a['id'],a['data']['name'],a['data']['model'],a['data']['vendor'],a['data']['ip'],evidence["name"],evidence["digest"]))
        elif name=='audit':
            snap=one(reg['snapshot'].values())
            assert snap['number']==4 and snap==d['snapshot'][snap['id']] and snap['register']['assets']==reg['asset'] and snap['register']['records']==reg['record']
            assert doc["reports"]==[r for r in p["reports"] if r["snapshot"]==snap["id"]]
            assert doc["map"]==snap["map"] and len(doc['reports'])==1 and fid not in doc["data"]["files"]
        elif name in ('selected','filtered'):
            assert reg['asset']=={a['id']:a} and not reg["record"] and doc["data"]["files"]=={fid:evidence}
            assert reg['blob']=={evidence['digest']:d['blob'][evidence['digest']]}
            assert not doc['reports'] and not reg['snapshot']
            assert all(h['target'] in (a['id'],fid) for h in doc['history'])
        elif name in ('checks','dated','site'):
            if name=='checks':
                assert reg['record']=={k:r for k,r in d['record'].items() if r['section']=='check'}
                assert len(reg['record'])==19 and not reg['asset']
            else:
                def within(x):
                    return datetime.datetime.fromtimestamp(x/1000,datetime.timezone.utc).date().isoformat()=="2026-12-10"
                def include(v,time):
                    return within(v[time]) if name=='dated' else v['data'].get("site")=="Dolina"
                for kind,time in [('asset','updated'),('record','at')]:
                    selected={k for k,v in d[kind].items() if include(v,time)}
                    assert selected<=reg[kind].keys()
                    assert all(v==d[kind][k] for k,v in reg[kind].items())
            assert not doc["reports"] and not reg["snapshot"]
        results[name]=dict(file=file.name,sha=sha(file.read_bytes()),assets=len(reg['asset']),records=len(reg["record"]),history=len(doc["history"]),files=len(doc["data"]["files"]),originals=len(doc["reports"]),blobs=len(reg['blob']))
    assert read(files['filtered'],B)[:2]==read(files['selected'],B)[:2]
    (recent(root).parent/'package-inspection.json').write_text(json.dumps(results,indent=2),encoding='utf8')
    return {k:[v['assets'],v['records'],v['files']] for k,v in results.items()}

def copied(source,root,kind):
    src=packages(source)[kind]
    local=one((root/'Inputs').glob("*.nexora*"))
    assert src.read_bytes()==local.read_bytes()
    p,data,manifest=read(local,B)
    assert p["demo"]
    if kind=='full':
        assert not list((root/'Files').rglob("Projekt/*.nexora"))
        assert not list((root/'Machine'/'Profiles').glob('*')) or profile(root,local,p['id'],B)['plan'] is None
    else:
        working=main_path(root)
        state=read(working,B)
        assert state[0]==p and state[1]==data and state[2]['purpose']=="Project"
        settings=profile(root,working,p['id'],B)
        assert not settings['watched'] and not settings['assigned'] and not any(settings['plan'][k] for k in ("csv","pdf","package"))
    with db_readonly(root/'Machine'/'projects.sqlite') as db:
        item=one(db.execute("SELECT id,name,site,path,secure FROM projects"))
        assert item[0]==p['id'] and item[1].startswith('Chroniony') and item[2]=='' and item[4]==1 and Path(item[3]).is_relative_to(root.resolve())
    return dict(assets=len(data['asset']),reports=len(p['reports']),files=len(p['data']['files']),copied=sha(local.read_bytes()))

def damage(source,root):
    src=packages(source)['selected']
    p,d,_=read(src,B)
    assert p['demo'] and len(d['asset'])==1
    assert (root/'.isolation').is_file()
    with db_readonly(src) as db:
        block=db.execute("SELECT body FROM item ORDER BY length(body) ASC LIMIT 1").fetchone()[0]
    content=bytearray(src.read_bytes())
    # The first chunk of a small encrypted item is wholly in one SQLite page.
    marker=block[:32]
    assert len(marker)==32 and content.count(marker)==1
    ofs=content.index(marker)+27
    content[ofs]^=1
    folder=root/'Inputs'
    folder.mkdir(exist_ok=True)
    file=folder/'Z-uszkodzony-DEMO.nexora-part'
    with file.open('xb') as f:f.write(content)
    return dict(size=len(content),corrupted=sha(content))

def changes(root,step):
    state=main_path(root)
    p,d,m=read(state,B)
    before,old,_=read(one((root/'Inputs').glob('DEMO-*.nexora-part')),B)
    ident=one(old['asset'])
    a=d['asset'][ident]
    assert p['id']==before['id'] and len(d['asset'])==1 and p['data']['files']==before['data']['files'] and d['blob']==old['blob']
    assert a['attachments']==old['asset'][ident]['attachments'] and one(p['data']['files'].values())['restricted']
    assert len(d['snapshot'])==int(step!='keep')
    if step!='keep':
        snap=one(d['snapshot'].values())
        assert not snap["approved"] and snap["incomplete"] and snap["register"]["assets"]==old['asset']
    operation={'keep':'merge','revision':'merge','undo':'undo','apply':'merge','duplicate':'merge','damage':'merge'}[step]
    assert p['history'][-1]["operation"]==operation
    revision=old['asset'][ident]['rev']
    if step in ('keep','revision','undo'):
        assert a['data']['vendor']=="Producent lokalny" and a['rev']==revision+1 and 'vendor' not in a['approved']
    else:
        assert a['rev']==revision+2
        assert {**a,"rev":revision}==old['asset'][ident]
    backups=sorted((root/'Files').rglob('Kopie/przed-*.nexora'),key=lambda f:f.stat().st_mtime_ns)
    prev,prior,_=read(backups[-1],B)
    if step=='undo':assert prior['asset'][ident]['data']==old['asset'][ident]['data']
    if step=='keep':assert prev['revision']==p['revision']-1 and prior['asset']==d['asset']
    if step=='revision':assert prev['revision']==p['revision']-1 and not prior['snapshot']
    if step=='apply':assert prior['asset'][ident]['data']['vendor']=="Producent lokalny"
    if step in ('duplicate','damage'):assert p==prev and prior==d
    return dict(working_sha=sha(state.read_bytes()),revision=p['revision'],vendor=a['data']['vendor'],entry_revision=a["rev"],snapshots=len(d["snapshot"]),events=len(p['history']),backups=len(backups))

if __name__=="__main__":
    mode,*args=sys.argv[1:]
    paths=list(map(Path,args))
    if mode=='export': result=review(paths[0])
    elif mode in ('full','selected'):result=copied(*paths,mode)
    elif mode=='break-copy':result=damage(*paths)
    else:result=changes(paths[0],mode)
    print("PASS",mode,result)

