"""Verify in-window zoom, constrained window and persistence of accessibility options."""
from pathlib import Path
import json
import sys
from PIL import Image,ImageStat
from portable import sha

def verify(folder):
    load=lambda f: json.loads(f.read_bytes())
    receipts=[]
    user=load(folder/"checked.json")
    assert user["lang"]=="en" and user["theme"]=="dark" and user["reduce_motion"] and user["zoom_pct"]==125
    changed=load(folder/"Machine"/"settings.json")
    assert changed==dict(user,zoom_pct=100)
    restart,=folder.glob("Restart-*")
    for root,scenario in [(folder,"zoom_keys"),(restart,"verify_zoom")]:
        r=load(root/"receipt.json")
        assert r["ok"] and r["scenario"]==scenario
        assert r["script"].lower()==sha((Path(__file__).parent/"ui"/(scenario+".json")).read_bytes())
        assert all(sha((root/q['name']).read_bytes())==q['sha256'].lower() for q in r['screens'])
        receipts.append(r)
    assert receipts[0]["exe"]==receipts[1]["exe"]
    sizes={}
    for name in ['s100','s125','s150','s175','s200','s225','s250','down','reset','home','initial','restored']:
        root=restart if name in ['initial','restored'] else folder
        data=load(root/f"{name}.json")
        # Top right Settings button, measured in egui points. Right inset
        # is 12 points for a narrow or 22 for a full-width header.
        title="Settings" if name in ['home','initial','restored'] else 'Ustawienia'
        r=next(x for x in data if x['label']==title)
        assert r["visible"]
        with Image.open(root/f"{name}.png") as image:
            assert image.size==(862,507)
            if title=="Settings":
                assert ImageStat.Stat(image.convert("L")).mean[0]<100
            elif name.startswith("s"):
                assert ImageStat.Stat(image.convert("L")).mean[0]>167
        pct={"down":175,"reset":100,"home":125,"initial":125,"restored":125}.get(name)
        if pct is None:
            pct=min(int(name[1:]),507/270*100)
        logical_width=86200/pct
        observed=86200/(r["rect"][2]+(12 if logical_width<700 else 22))
        assert abs(observed-pct)<0.6,(name,pct,observed)
        sizes[name]=round(observed,2)
    print("PASS",sizes)

if __name__=="__main__":
    verify(Path(sys.argv[1]))
