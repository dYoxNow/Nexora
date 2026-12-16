"""Independent, DEMO-only checks around the confidential evidence UI tests."""
from pathlib import Path
import sys
from portable import read,sha
from preferences import B,CUSTOM,one

def proof(root,step):
    data=root/CUSTOM
    file=one(data.rglob('Projekt/*.nexora'))
    image=one((root/'Inputs').glob('Znacznik*'))
    raw=image.read_bytes()
    old,d0,_=read(one(data.rglob("Audyty/*.nexora")),B)
    p,d,_=read(file,B)
    assert p["reports"]==old["reports"] and d["snapshot"]==d0["snapshot"]
    new=one(set(p["data"]["files"])-set(old["data"]["files"]))
    att=p['data']['files'][new]
    protected=step!='added'
    assert att["name"]==image.name and att["author"]=="Recenzent testowy"
    assert att["description"]=="Testowe oznaczenie końca toru na zdjęciu" and att["restricted"]==protected
    assert att["digest"]==sha(raw) and d["blob"][sha(raw)]==raw and att["bytes"]==len(raw)
    router=one(a for a in d["asset"].values() if a["data"]["name"]=="Router brzegowy")
    assert set(router["attachments"])-set(d0["asset"][router["id"]]["attachments"])=={new}
    assert router["rev"]==1+d0["asset"][router["id"]]["rev"]
    assert all(a==d0["asset"][k] for k,a in d["asset"].items() if k!=router["id"])
    assert d['record']==d0['record']
    audits=[(f,read(f,B)) for f in data.rglob('Kopie/przed-*.nexora')]
    assert any(q==old and dd==d0 for _,(q,dd,_) in audits)
    if step=='promoted':
        assert any(pp["data"]["files"].get(new,{}).get("restricted") is False for _,(pp,_,_) in audits)
        assert any(s["operation"]=="restrict-attachment" and s["target"]==new for s in p['history'])
    if step=='duplicate':
        assert any(q==p and dd==d for _,(q,dd,_) in audits)
    assert 0<len(list(data.rglob('Kopie/recovery-*.nexora')))<=2
    for f in data.rglob("*.nexora"):
        payload=f.read_bytes()
        assert raw not in payload and att["description"].encode() not in payload
    exported=list(root.rglob('Dowod-*'))
    if step=='approved':
        saved=one(exported)
        assert saved.read_bytes()==raw and saved.parent.name=='Outputs'
    else:
        assert not exported
    return dict(id=new,revision=p['revision'],evidence_hash=sha(raw),protected=protected,backups=len(audits),exports=len(exported))

if __name__=="__main__":
    step,folder=sys.argv[1:]
    print("PASS",step,proof(Path(folder),step))

