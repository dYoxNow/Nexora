"""Independent acceptance checks on synthetic isolated storage trials only."""
from contextlib import closing
from pathlib import Path
import json
import shutil
import sqlite3
import tempfile
import sys
from portable import read, sha, fixture_key, secured_tag, decode, main_path
from nacl.exceptions import CryptoError

SAMPLE="DEMO próba zapisu ą"
FIRST="KONTROLA-PRYWATNA-7D83"
NEXT="PRZERWANA-ZMIANA-2ED4"
CREDENTIALS=[SAMPLE,"To złe hasło","Zła próba","omyłka"]
UI_VALUES=["TEST ZAPISU #DI93","DEMO-PÓŁNOC-ÜB","Autor QA 4628"]

def one(directory,pattern):
    found=list(directory.glob(pattern))
    assert len(found)==1,(pattern,len(found))
    return found[0]

def no_markers(root, markers):
    count=0
    for f in root.rglob("*"):
        if not f.is_file() or f.name.endswith((".png",".log")):
            continue
        data=f.read_bytes()
        for marker in markers:
            assert marker not in str(f.relative_to(root))
            for encoding in ("utf-8","utf-16-le","utf-16-be"):
                assert marker.encode(encoding) not in data,(f.name,encoding)
        count+=1
    return count

def profile_for(base,f,pid,phrase):
    with closing(sqlite3.connect(f.resolve().as_uri()+"?mode=ro",uri=True)) as db:
        version, salt=db.execute("select version,salt from meta where k=1").fetchone()
    key=fixture_key(salt,phrase,version)
    for file in (base/"Profiles").iterdir():
        value=str(f.resolve()).encode("utf-16-le")
        tag=secured_tag(key,"local/1/"+pid,value)
        if file.name!=tag:
            continue
        profile=json.loads(decode(file.read_bytes(),tag,key))
        assert Path(profile["last_path"]).resolve()==f.resolve()
        assert "allow_elevation" not in profile and "token" not in profile
        return profile
    raise AssertionError("Profile not found")

def verify_crashes(root):
    sample = sys.stdin.buffer.read(64).decode('ascii')
    assert len(sample) == 64 and sample != SAMPLE
    credentials = [sample, *CREDENTIALS]
    summary=json.loads((root/"storage.json").read_bytes())
    assert summary["process_kills"]==2
    checks={}
    count=0
    for name in ("write","write-secure"):
        source=root/name
        f=source/"Test awarii.nexora"
        journal=f.with_name(f.name+"-journal")
        baseline=json.loads((source/"baseline.json").read_bytes())
        case=summary[name]
        assert case["revision"]==baseline["revision"]==2
        assert case["project_model"]==baseline["model"]
        assert sha(f.read_bytes())==case["source_after_kill"]!=baseline["file"]
        assert journal.read_bytes()[:8]==bytes.fromhex("d9d505f920a163d7")
        phrase=sample if baseline["protected"] else None
        dest=root/("reopen-"+name)
        backup=one(dest,"*/Dokumentacja_OT/*/Kopie/*.nexora")
        reopened=one(dest,"*/Dokumentacja_OT/*/Projekt/*.nexora")
        a=read(reopened,phrase)
        assert read(backup,phrase)==a
        assert a[0]["name"]==FIRST and a[0]["demo"]
        assert len(a[1]["asset"])==case["rows"]==768
        assert all(x["data"]["note"]==FIRST+"|"+"b"*3680 for x in a[1]["asset"].values())
        # Exercise the separate system sqlite3 on a disposable copy of the
        # exact two files left behind at termination. Never open originals RW.
        with tempfile.TemporaryDirectory() as work:
            twin=Path(work)/f.name
            shutil.copyfile(journal,Path(work)/journal.name)
            shutil.copyfile(f,twin)
            with closing(sqlite3.connect(twin)) as db:
                db.execute("PRAGMA trusted_schema = OFF")
                assert db.execute("PRAGMA integrity_check").fetchall()==[("ok",)]
            assert not (Path(work)/journal.name).exists()
            # Fresh encryption changes nonces. Compare the decoded records.
            assert read(twin,phrase)[:2]==a[:2]
        if phrase:
            count+=no_markers(source,credentials+[FIRST,NEXT])
            count+=no_markers(dest,credentials+[FIRST,NEXT])
            profile=profile_for(dest/"Machine",reopened,a[0]["id"],phrase)
            assert not profile["online"]["check_enabled"]
            try:
                read(reopened,"niepoprawne")
                raise AssertionError("Wrong phrase accepted")
            except CryptoError:
                pass
        checks[name]=len(a[1]["asset"])
    for name in ("capacity","lock","integrity"):
        data=root/name
        count+=no_markers(data,[FIRST,NEXT]+credentials)
        emergency=one(data,"Machine/Odzyskiwanie/*.nexora")
        last=read(emergency,sample)
        assert last[0]["revision"]==3
        if name=="capacity":
            assert summary[name]["sqlite_code"]==13
            assert last[:2]==read(data/"Limit.nexora",sample)[:2]
            assert list(map(len,last[1]["blob"].values()))==[2097152]
        if name=="lock":
            assert last[:2]==read(one(data,"*/Dokumentacja_OT/*/Projekt/*.nexora"),sample)[:2]
            old=read(one(data,"*/Dokumentacja_OT/*/Kopie/*.nexora"),sample)
            assert old[0]["revision"]==2 and len(old[1]["asset"])==3 and len(last[1]["asset"])==4
        if name=="integrity":
            clean=read(data/"Kopia.nexora",sample)
            assert clean[1]["blob"]==last[1]["blob"]
            assert clean[0]["revision"]==2
            rejected=False
            try:
                read(data/"Uszkodzony.nexora",sample)
            except (CryptoError, AssertionError):
                rejected=True
            assert rejected
        checks[name]=last[0]["revision"]
    return dict(checks=checks,files_scanned=count)

def protected_ui(root):
    f=main_path(root)
    p,d,m=read(f,SAMPLE)
    assert p["name"]==UI_VALUES[0] and p["site"]==UI_VALUES[1] and p["author"]==UI_VALUES[2]
    scanned=sum(no_markers(root/name,CREDENTIALS+UI_VALUES) for name in ("Files","Machine"))
    assert not json.loads((root/"result.json").read_bytes())["error"]
    again=one(root,"Restart-*/result.json")
    status=json.loads(again.read_bytes())
    assert not status["error"] and status["elapsed_ms"]>=60000
    assert (again.parent/"idle.png").exists()
    assert {w["label"] for w in json.loads((again.parent/"idle.json").read_bytes())} >= {"Hasło projektu","Odblokuj"}
    profile=profile_for(root/"Machine",f,p["id"],SAMPLE)
    assert not profile["online"]["check_enabled"]
    assert json.loads((root/"Machine/settings.json").read_bytes())["lock_minutes"]==1
    return dict(revision=p["revision"],protected_files=scanned,elapsed=status["elapsed_ms"])

def migrated_ui(root):
    files=list(root.glob("Files/*/*/Projekt/*.nexora"))
    assert len(files)==2
    first,second=sorted((read(f,SAMPLE) for f in files),key=lambda parts:parts[2]["schema"])
    assert first[2]["schema"]==1 and second[2]["schema"]==2
    first[0]["schema"]=2
    assert first[0:2]==second[0:2]
    with closing(sqlite3.connect(files[0].resolve().as_uri()+'?mode=ro',uri=True)) as a, \
         closing(sqlite3.connect(files[1].resolve().as_uri()+'?mode=ro',uri=True)) as b:
        assert a.execute("select salt from meta").fetchone()!=b.execute("select salt from meta").fetchone()
    status=json.loads(one(root,"Restart-*/result.json").read_bytes())
    assert not status["error"]
    return dict(migration="1 -> 2",revision=first[0]["revision"],protected_files=sum(no_markers(root/n,CREDENTIALS+UI_VALUES) for n in ("Files","Machine")))

def access_ui(root):
    entry=json.loads((root/"access.json").read_bytes())
    assert entry["access_denied"] and entry["error_seen"] and entry["acl_restored"]
    start=one(root,"Restart-*/denied.json")
    controls=json.loads(start.read_bytes())
    assert {v["label"] for v in controls}>={"Ponów","Wybierz folder","Błąd zapisu"}
    if entry["mode"]=="restore":
        assert (start.parent/"notice.png").exists()
        recent=json.loads(one(root,"Restart-*/recent.json").read_bytes())
        assert any("Dolina" in item["label"] for item in recent)
        name="restored"
    else:
        name="retried" if entry["mode"]=="retry" else "moved"
    end=json.loads(one(root,"Restart-*/"+name+".json").read_bytes())
    labels=[v["label"] for v in end]
    assert "Błąd zapisu" not in labels and any(s.startswith("Zapisano o") for s in labels)
    backup=one(root,"Machine/Odzyskiwanie/*.nexora")
    dest=one(root,"*/Dokumentacja_OT/*/Projekt/*.nexora")
    assert ("OneDrive test ąę ü №1" in dest.parts)==(entry["mode"]=="redirect")
    a=read(backup)
    b=read(dest)
    assert a==b
    assert len(b[1]["asset"])==82 and len(b[0]["reports"])==7
    with closing(sqlite3.connect((root/"Machine/projects.sqlite").resolve().as_uri()+"?mode=ro",uri=True)) as db:
        data=db.execute("select path,recovery from projects").fetchall()
        assert len(data)==1 and Path(data[0][0]).resolve()==dest.resolve() and data[0][1]==0
    return dict(mode=entry["mode"],assets=len(b[1]["asset"]),reports=len(b[0]["reports"]),revision=b[0]["revision"])

if __name__=="__main__":
    root=Path(sys.argv[1])
    method={"protected":protected_ui,"migrated":migrated_ui,"access":access_ui}[sys.argv[2]] if len(sys.argv)>2 else verify_crashes
    report = json.dumps(method(root), indent=2)
    (root / "independent.json").write_text(report, encoding="utf-8")
    print(report)
