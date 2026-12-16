"""Independent inspection of settings, encryption changes and post-audit exports.
Only synthetic data created by validation/ui. Never point at a real user project.
"""
from pathlib import Path
from contextlib import closing
import sys, sqlite3, hmac, csv, io, json, zlib
import pypdfium2 as pdfium
from PIL import Image,ImageChops
from pypdf import PdfReader
from portable import read, sha, fixture_key, decode
from editions import neutral, compact

A="DEMO kopia ochronna ą 01"
B="DEMO kopia ochronna ą 02"
SITE="Dolina Łódź Północ DEMO 例"
ORG="Organizacja Demonstracyjna"
CUSTOM="OneDrive test ąę ü №1"

def db_readonly(path):
    return closing(sqlite3.connect(path.resolve(strict=True).as_uri()+"?mode=ro",uri=True))

def one(paths):
    only,=paths
    return only

def derived(path,pw):
    with db_readonly(path) as db:
        salt,ver=db.execute('SELECT salt,version FROM meta WHERE k=1').fetchone()
    assert bool(salt)==bool(pw) and ver>=2
    return fixture_key(salt,pw,ver) if salt else None

def profile(root,path,proj,pw=None):
    key=derived(path,pw)
    value=str(path.resolve()).encode('utf-16le')
    raw=("local/1/"+proj).encode()+b"\x00"+len(value).to_bytes(8,"little")+value
    tag=sha(hmac.digest(key[32:],b"index/2\x00"+raw,"sha256")) if key else sha(raw)
    raw=(root/'Machine'/'Profiles'/tag).read_bytes()
    data=json.loads(decode(raw,tag,key) if key else raw)
    assert Path(data["last_path"])==path.resolve() and 'allow_elevation' not in data
    assert not data['online']['check_enabled']
    return data

def plan(root,secs,keep,output):
    return dict(folder=str((root/CUSTOM).resolve()),enabled=True,interval=secs,recovery=keep,csv=output,pdf=output,package=output)

def verify_global(root):
    cfg=json.loads((root/'Machine'/'settings.json').read_bytes())
    assert cfg['plan']==plan(root,3,5,False)
    assert not list(root.rglob('*.pdf')) and not list(root.rglob('*.csv'))
    projects=list((root/CUSTOM).rglob('Projekt/*.nexora'))
    assert len(projects)==2
    base=read(projects[0])
    for path in projects:
        assert read(path)==base
        assert profile(root,path,base[0]['id'])['plan'] is None
    local=one((root/'Files').rglob('Projekt/*.nexora'))
    assert read(local)==base
    override=profile(root,local,base[0]['id'])['plan']
    assert Path(override['folder'])==local.resolve().parents[3]
    assert override['interval']==override['recovery']==1,override
    return dict(unmodified_projects=3,global_interval=3,global_retention=5,own_interval=override["interval"])

def csv_check(path,assets):
    assert path.read_bytes().startswith(b'\xef\xbb\xbf')
    with path.open(encoding='utf-8-sig',newline='') as h:
        rows=list(csv.DictReader(h,delimiter=';'))
    assert {r['uuid'] for r in rows}==assets.keys() and len(rows)==len(assets)
    count=0
    for r in rows:
        a=assets[r['uuid']]
        meta={'uuid':a['id'],'revision':str(a['rev']),'domain':a['domain'],'lifecycle':a['lifecycle'],'links':'; '.join(a['links']),'ot_attachments':'; '.join(a['attachments']),'ot_approved':'; '.join(a['approved']),'ot_author':a['author'],'ot_updated':str(a['updated']),'ot_section':'asset','ot_schema':'OTREG1'}
        assert meta.keys()<=r.keys()
        for k,v in r.items():
            raw=meta.get(k,a['data'].get(k.removeprefix('field.'),''))
            assert neutral(raw)==v,(k,raw,v)
            count+=1
    return count

def pdf_check(root,path,logo,edition):
    reader=PdfReader(path)
    renderer=pdfium.PdfDocument(path)
    prototype=Image.open(io.BytesIO(logo)).convert('RGB')
    assert prototype.size==(192,64)
    assert len(reader.pages)==len(edition['pages'])==len(renderer)
    assert reader.metadata is None or not any(reader.metadata.get(k) for k in ('/Creator','/Producer'))
    for i,(page,layout) in enumerate(zip(reader.pages,edition['pages'])):
        s=page.extract_text()
        assert 'Do użytku wewnętrznego' in s and ORG in s and 'DEMO' in s and 'Nexora' not in s
        if not i: assert SITE in s and 'Recenzent testowy' in s
        assert compact(s)==compact(''.join(op['Text']['s'] for op in layout['ops'] if 'Text' in op))
        pic=one(page.images).image.convert('RGB')
        assert ImageChops.difference(pic,prototype).getbbox() is None
        renderer[i].render(scale=1.5).to_pil().save(root/f'proof-{i+1:02}.png')
    renderer.close()

def protection(root):
    original=one((root/'Files').rglob('Projekt/Dolina*.nexora'))
    copies=sorted((root/'Files').rglob('Projekt/Chroniony*.nexora'),key=lambda p:len(p.stem))
    assert len(copies)==2
    first=read(original)
    assert first[0]['site']==SITE and first[0]['author']=='Recenzent testowy'
    profiles=[]
    for f,pw in zip(copies,(A,B)):
        p,d,m=read(f,pw)
        assert p==first[0] and d==first[1]
        assert m['revision']==first[2]['revision']
        profiles.append(profile(root,f,p['id'],pw))
        assert not any(profiles[-1]['plan'][field] for field in ('pdf','csv'))
    assert derived(copies[0],A)!=derived(copies[1],B)
    base=root/CUSTOM
    path=one(base.rglob('Projekt/*.nexora'))
    p,d,m=read(path,B)
    pr=profile(root,path,p['id'],B)
    assert pr['plan']==plan(root,2,2,True) and pr['profile']=='Quick'
    assert len(d['asset'])==82 and d['asset']==first[1]['asset']
    assert p['reports'][:-1]==first[0]['reports']
    assert len(p['reports'])==8 and len(d['snapshot'])==4
    for ident,snap in first[1]['snapshot'].items(): assert d['snapshot'][ident]==snap
    last=p['reports'][-1]
    snap=d['snapshot'][last['snapshot']]
    assert last['kind']=='SUM' and snap['number']==4 and snap['profile']=='Quick' and not snap['incomplete']
    assert last['site']==p['site']==SITE and last['author']==p['author']=='Recenzent testowy'
    org=p['data']['org']
    assert org['organization']==ORG and org==snap['register']['org']
    package=one(base.rglob('Audyty/*.nexora'))
    assert read(package,B)==(p,d,m)
    csv_cells=csv_check(one(base.rglob('Audyty/*.csv')),d['asset'])
    path_pdf=one(base.rglob('Raporty/*.pdf'))
    assert path_pdf.read_bytes()==d['blob'][last['pdf']]
    model=json.loads(zlib.decompress(d['blob'][last['model']]))
    pdf_check(root,path_pdf,d['blob'][org['logo']],model)
    with db_readonly(root/'Machine'/'projects.sqlite') as db:
        rows=db.execute('SELECT name,site,path FROM projects WHERE secure=1').fetchall()
        assert len(rows)==3
        assert all(not site and name.startswith("Chroniony ·") for name,site,_ in rows)
    # Technical test screenshots, inputs, explicit CSV/PDF and the original
    # plaintext copy are intentionally out of scope of this byte scan.
    encrypted=[*copies,path,package,*base.rglob('Kopie/*.nexora'),*(root/'Machine'/'Profiles').iterdir()]
    for f in encrypted:
        raw=f.read_bytes()
        for token in (A,B,SITE,ORG,'Recenzent testowy'):
            assert token.encode() not in raw and token.encode('utf-16le') not in raw
    return dict(assets=len(d['asset']),snapshots=len(d['snapshot']),reports=len(p['reports']),new_pdf=last['pdf'],pages=len(model['pages']),profile_files=3,csv_cells=csv_cells,scanned=len(encrypted))

if __name__=="__main__":
    label,folder=sys.argv[1:]
    print("PASS",label,{"protected":protection,"global":verify_global}[label](Path(folder)))

