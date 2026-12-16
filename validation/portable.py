"""Independent, read-only validation of synthetic test artifacts.
Uses CPython sqlite3, zlib, hashlib and json. Does not launch Nexora or read user settings.
"""
from pathlib import Path
import hashlib, json, sqlite3, zlib
from contextlib import closing

def sha(data):
    return hashlib.sha256(data).hexdigest()

def tag(kind, ident):
    value = ident.encode()
    return sha(kind.encode() + b"\x00" + len(value).to_bytes(8, "little") + value)

def fixture_key(salt, phrase, version):
    from nacl.pwhash import argon2id
    assert phrase and len(salt) == 16
    return argon2id.kdf(32 if version<2 else 64, phrase.encode(), salt, opslimit=3, memlimit=64*1024*1024)

def decode(body, aad, key):
    from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_decrypt as decrypt
    assert len(body) >= 40
    return decrypt(body[24:], aad.encode(), body[:24], key[:32])

def secured_tag(key, kind, value):
    import hmac
    data = kind.encode() + b"\x00" + len(value).to_bytes(8, "little") + value
    if len(key)==32:
        return sha(key+data)
    return sha(hmac.digest(key[32:],b"index/2\x00"+data,"sha256"))

def read(path, fixture_phrase=None):
    path = Path(path).resolve(strict=True)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("PRAGMA trusted_schema = OFF")
        db.execute("PRAGMA query_only = ON")
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert db.execute("PRAGMA application_id").fetchone()[0] == 0x4e585231
        version, salt, digest, body = db.execute("SELECT version,salt,digest,payload FROM meta WHERE k=1").fetchone()
        assert version in (0,1,2) and bool(salt) == bool(fixture_phrase)
        if version>=2:
            assert sha(body)==digest
        if salt:
            key=fixture_key(salt,fixture_phrase,version)
            body=decode(body,"project-manifest/1",key)
            lookup=lambda kind,ident: secured_tag(key,kind,ident.encode())
        else:
            lookup=tag
        if version<2:
            assert sha(body)==digest
        manifest = json.loads(zlib.decompress(body))
        parts = manifest["items"]
        assert manifest["schema"] == version
        assert db.execute("SELECT COUNT(*) FROM item").fetchone()[0] == len(parts)
        assert len({(i["id"], i["kind"]) for i in parts}) == len(parts)
        decoded = {k: {} for k in ("project","asset","record","blob","snapshot")}
        for item in parts:
            kind, ident = item["kind"], item["id"]
            index = lookup(kind, ident)
            row = db.execute("SELECT site,domain,body FROM item WHERE k=?", (index,)).fetchone()
            site, domain, body = row
            assert site == lookup("site",manifest["project"]) and domain == lookup("domain",item["domain"])
            if version == 2:
                assert sha(body) == item['stored']
            if salt:
                body=decode(body, f"item/1/{index}/{item['digest']}", key)
            if kind not in {"blob","asset","record"} or (kind in {"asset","record"} and item["len"]>=8192):
                body = zlib.decompress(body)
            assert sha(body)==item["digest"] and len(body)==item["len"]
            if kind=="blob":
                assert sha(body)==ident
                decoded[kind][ident]=body
            else:
                value=json.loads(body)
                assert value["id"]==ident
                if kind in {"asset","record"}:
                    assert item["domain"]==value["domain"]
                decoded[kind][ident]=value
    assert len(decoded["project"])==1
    project = decoded["project"][manifest["project"]]
    assert project["revision"]==manifest["revision"] and project["site"]==manifest["site"]
    assets=decoded["asset"]
    records=decoded["record"]
    files=project["data"]["files"]
    sources=project["data"]["sources"]
    keys=set(assets)|set(records)|set(files)|set(sources)
    for asset in assets.values():
        assert set(asset["attachments"])<=files.keys()
        assert set(asset["links"])<=keys
    for entry in records.values():
        assert not entry["asset"] or entry["asset"] in assets
        assert not entry["source"] or entry["source"] in sources
        assert set(entry["refs"])<=keys
    for attachment in files.values():
        if not attachment["external"]:
            assert len(decoded["blob"][attachment["digest"]])==attachment["bytes"]
    for report in project["reports"]:
        assert report["snapshot"] in decoded["snapshot"]
        assert decoded["blob"][report["pdf"]].startswith(b"%PDF-")
        assert report["model"] in decoded["blob"]
    return project, decoded, manifest

def main_path(output):
    files=list(Path(output,"Files").glob("Dokumentacja_OT/*/Projekt/*.nexora"))
    assert len(files)==1, len(files)
    return files[0]

def verify_inventory(output):
    project, data, manifest = read(main_path(output))
    assert project["demo"] and manifest["purpose"]=="Project"
    assert "inventory.1/Serwis" in project["prefs"]
    new=[a for a in data["asset"].values() if a["data"].get("name")=="Przekaźnik testowy"]
    assert len(new)==1
    a=new[0]
    assert a["data"].get("TOR_PROJEKTU")=="0012" and a["data"]["role"]=="plc" and not a["data"].get("ip")
    assert a["rev"]==2 and a["data"]["vendor"]=="Producent PL"
    earlier=[i["previous_asset"] for i in project["history"] if i["target"]==a["id"] and i["previous_asset"]]
    assert earlier and earlier[-1]["rev"]==1 and earlier[-1]["author"]
    return {"assets":len(data["asset"]),"record_revision":a["rev"],"prior":len(earlier),"leading_zeroes":True}

def verify_csv(output):
    project, data, manifest = read(main_path(output))
    files=list(Path(output,"Outputs").glob("*.csv"))
    assert len(files)==1
    return verify_inventory_csv(data,files[0])

def verify_inventory_csv(data,path):
    import csv
    assert path.read_bytes().startswith(b"\xef\xbb\xbf")
    with path.open(encoding="utf-8-sig",newline="") as stream:
        r=csv.DictReader(stream,delimiter=";")
        columns=r.fieldnames
        rows=list(r)
    assert set(row["uuid"] for row in rows)==set(data["asset"]) and len(rows)==len(data["asset"])
    for row in rows:
        a=data["asset"][row["uuid"]]
        assert int(row["revision"])==a["rev"] and row["domain"]==a["domain"] and row["ot_schema"]=="OTREG1"
        for k in ["name","role","vendor","model","ip","zone","owner"]:
            if k in a["data"]:
                assert row[k]==a["data"][k],k
    return {"rows":len(rows),"columns":len(columns),"identities":True}

def verify_restore(output):
    project, data, manifest = read(main_path(output))
    recent=max(Path(output).glob("Restart-*"), key=lambda p:p.stat().st_mtime)
    subset_file,=recent.glob("Outputs/*.nexora-part")
    full_file,=recent.glob("Outputs/*.nexora")
    assert read(full_file)==(project,data,manifest)
    small, subset, submanifest=read(subset_file)
    assert len(subset["asset"])==1 and submanifest["purpose"]=="Selection"
    a,=subset["asset"].values()
    assert a==data["asset"][a["id"]] and a["rev"]==3 and a["data"]["TOR_PROJEKTU"]=="0012"
    assert not a["data"].get("vendor")
    assert [h["previous_asset"]["rev"] for h in small["history"] if h["previous_asset"]]==[1,2]
    return {"identical_full_export":True,"subset_assets":len(subset["asset"]),"preserved_uuid":True,"revision":3,"snapshots":len(data["snapshot"]),"reports":len(project["reports"])}

def verify_bulk(output):
    from openpyxl import load_workbook
    sheet,=Path(output,"Outputs").glob("*.xlsx")
    before,=Path(output,"Files").glob("Dokumentacja_OT/*/Kopie/przed-zmiana-*.nexora")
    _, chosen, _=read(before)
    p, undone, _=read(main_path(output))
    book=load_workbook(sheet,read_only=True)
    data=list(book.worksheets[0].values)
    assert len(data)==7 and book.sheetnames[1]=="Słownik pól"
    records=[dict(zip(data[4],row)) for row in data[5:]]
    ids={row["uuid"] for row in records}
    assert ids=={i for i,a in chosen["asset"].items() if a["data"].get("owner")=="Supervisor XX"}
    assert all(row["owner"]=="Supervisor XX" for row in records)
    assert all(chosen["asset"][i]["data"]["owner"]=="Supervisor XX" and "owner" not in chosen["asset"][i]["approved"] for i in ids)
    assert all(undone["asset"][i]["data"]["owner"]=="O&M" for i in ids)
    assert chosen["asset"].keys()==undone["asset"].keys()
    assert all(chosen["asset"][i]==v for i,v in undone["asset"].items() if i not in ids)
    assert p["history"][-1]["operation"]=="undo"
    return {"selected":len(ids),"untouched":len(undone["asset"])-len(ids),"undo":True,"xlsx_fields":len(data[4])}

if __name__=="__main__":
    import argparse
    parser=argparse.ArgumentParser()
    parser.add_argument("dir",type=Path)
    parser.add_argument("test",choices=["inventory","csv","read","restore","bulk"])
    args=parser.parse_args()
    if args.test=="read":
        p, d, m=read(args.dir)
        print({k:len(v) for k,v in d.items()})
    else:
        print({"inventory":verify_inventory,"csv":verify_csv,"restore":verify_restore,"bulk":verify_bulk}[args.test](args.dir))

