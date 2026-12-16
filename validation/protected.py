"""Independent, read-only check of the fixed encrypted UI fixture and its backups."""
import json, sys, zlib, hashlib, sqlite3
from pathlib import Path
from contextlib import closing
from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_decrypt as decrypt
from nacl.exceptions import CryptoError
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from portable import main_path, sha

PASSWORD="TestDemo_602_Łącze".encode()

def unseal(data, aad, key):
    return decrypt(data[24:], aad.encode(), data[:24], key)

def derived(salt):
    return Argon2id(salt=salt,length=32,iterations=3,lanes=1,memory_cost=65536).derive(PASSWORD)

def index(key, kind, value):
    body=value.encode()
    return sha(key+kind.encode()+b"\0"+len(body).to_bytes(8,"little")+body)

def project(path):
    with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro", uri=True)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        assert db.execute("PRAGMA integrity_check").fetchall()==[("ok",)]
        version,salt,digest,raw=db.execute("SELECT version,salt,digest,payload FROM meta").fetchone()
        assert len(salt)==16 and version==1
        key=derived(salt)
        plain=unseal(raw,"project-manifest/1",key)
        assert sha(plain)==digest
        meta=json.loads(zlib.decompress(plain))
        assert meta["site"]=="Łąka QA"
        try:
            unseal(raw,"project-manifest/1",bytes(32))
        except CryptoError:
            pass
        else:
            raise AssertionError("unauthenticated decryption")
        nonces={raw[:24]}
        types={}
        assert db.execute("SELECT count(*) FROM item").fetchone()[0]==len(meta["items"])
        for i in meta["items"]:
            ident=i["id"]
            kind=i["kind"]
            k=index(key,kind,ident)
            row=db.execute("SELECT body,domain,site FROM item WHERE k=?",(k,)).fetchone()
            payload=row[0]
            assert row[1]==index(key,"domain",i["domain"]) and row[2]==index(key,"site",meta["project"])
            assert payload[:24] not in nonces
            nonces.add(payload[:24])
            value=unseal(payload,"item/1/"+k+"/"+i["digest"],key)
            if kind!="blob" and (kind not in {"asset","record"} or i["len"]>=8192):
                value=zlib.decompress(value)
            assert sha(value)==i["digest"] and len(value)==i["len"]
            types.setdefault(kind,{})[ident]=value if kind=="blob" else json.loads(value)
        return key,types

def validate(root):
    assert (root/".isolation").read_bytes()==b"ui-regression-1"
    files=list((root/"Files").rglob("*.nexora"))
    assert len(files)>=3
    source=(root/"Inputs"/"Dokument-demo.png").read_bytes()
    target,=root.glob("Restart-*/Outputs/Dowod-*.png")
    assert target.read_bytes()==source
    known=[PASSWORD,b"000142",b"Rejestrator 001",b"TEST-QA",b"Dokument-demo.png",b"098311",b"Tester QA","Łąka QA".encode(),source[:64],sha(source).encode()]
    for path in [*files,*(root/"Machine").rglob("*")]:
        if path.is_file():
            body=path.read_bytes()
            assert not any(test in body for test in known),path.name
    main=main_path(root)
    for f in files:
        if f!=main:
            project(f)
    key,types=project(main)
    (a,)=types["asset"].values()
    assert a["data"]["name"]=="Rejestrator 001" and a["domain"]=="TEST-QA"
    assert types["blob"][sha(source)]==source
    project_item,=types["project"].values()
    assert project_item["name"]=="Szkic chroniony 000142"
    ref=next(f for f in project_item["data"]["files"].values() if f["digest"]==sha(source))
    assert ref["restricted"] and "098311" in ref["description"]
    profile_path,=(root/"Machine"/"Profiles").glob("*")
    profile=json.loads(unseal(profile_path.read_bytes(),profile_path.name,key))
    assert not profile["drafts"]
    return {"verified_databases":len(files),"authentication":True,"cleartext_markers":0,"profile_authenticated":True,"restored_draft":True,"restricted":True,"image_bytes":len(source),"exact_image":True}
if __name__=="__main__":
    print(validate(Path(sys.argv[1])))

