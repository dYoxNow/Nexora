"""Cross-check encrypted GUI trials with PyNaCl and independent SQLite reads."""
from contextlib import closing
import json
from pathlib import Path
import secrets
import sqlite3
import sys
import zlib

from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_encrypt as encrypt

from portable import fixture_key, main_path, read, secured_tag, sha
from storage import CREDENTIALS, SAMPLE, UI_VALUES, no_markers, one

DEMO_PHRASE = "TestDemo_602_Łącze"


def seal(data, aad, key):
    nonce = secrets.token_bytes(24)
    return nonce + encrypt(data, aad.encode(), nonce, key)


def encode(model):
    return json.dumps(model, separators=(",", ":"), ensure_ascii=False).encode()


def create_older_copy(seed, location, version):
    """Build the two historical formats from a single empty, synthetic project."""
    assert version in (0, 1)
    project, data, manifest = read(main_path(seed), SAMPLE)
    assert project["name"] == UI_VALUES[0] and project["site"] == UI_VALUES[1]
    assert len(manifest["items"]) == 1 and not data["blob"] and not data["asset"]
    project["schema"] = manifest["schema"] = version
    body = encode(project)
    salt = secrets.token_bytes(16)
    key = fixture_key(salt, SAMPLE, version)
    item, = manifest["items"]
    assert item["kind"] == "project"
    del item["stored"]
    item["len"], item["digest"] = len(body), sha(body)
    tag = secured_tag(key, "project", item["id"].encode())
    site = secured_tag(key, "site", project["id"].encode())
    domain = secured_tag(key, "domain", item["domain"].encode())
    payload = zlib.compress(encode(manifest))
    sealed = seal(zlib.compress(body), f"item/1/{tag}/{sha(body)}", key)
    header = seal(payload, "project-manifest/1", key)
    folder = location / "Inputs"
    folder.mkdir()
    out = folder / "DEMO-migration.nexora"
    out.touch(exist_ok=False)
    with closing(sqlite3.connect(out)) as database, database:
        database.executescript("""
            PRAGMA application_id = 0x4e585231;
            CREATE TABLE meta (k INTEGER PRIMARY KEY CHECK(k=1), version INTEGER NOT NULL,
                salt BLOB NOT NULL, digest TEXT NOT NULL, payload BLOB NOT NULL);
            CREATE TABLE item (k TEXT PRIMARY KEY, site TEXT NOT NULL, domain TEXT NOT NULL,
                body BLOB NOT NULL) WITHOUT ROWID;
            CREATE INDEX scope_lookup ON item(site,domain,k);
        """)
        database.execute("INSERT INTO meta VALUES (1,?,?,?,?)", (version, salt, sha(payload), header))
        database.execute("INSERT INTO item VALUES (?,?,?,?)", (tag, site, domain, sealed))
    assert read(out, SAMPLE)[0] == project
    return dict(schema=version, sha256=sha(out.read_bytes()))


def verify_copy(root):
    source = one(root / "Inputs", "*.nexora")
    target = main_path(root)
    before, old_data, meta = read(source, SAMPLE)
    after, new_data, manifest = read(target, SAMPLE)
    assert meta["schema"] in (0, 1) and manifest["schema"] == 2 and after["schema"] == 2
    before["schema"] = 2
    assert (before, old_data) == (after, new_data)
    salts = []
    for path in (source, target):
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
            salts.append(db.execute("SELECT salt FROM meta").fetchone()[0])
    assert len(set(salts)) == 2
    count = sum(no_markers(root / d, CREDENTIALS + UI_VALUES) for d in ("Inputs", "Files", "Machine"))
    return dict(source=meta["schema"], target=manifest["schema"], revision=after["revision"],
                rekeyed=True, files=count, data_equal=True)


def verify_draft(root):
    project, decoded, manifest = read(main_path(root), DEMO_PHRASE)
    assert manifest["schema"] == 2 and project["name"] == "Szkic chroniony 000142"
    asset, = decoded["asset"].values()
    assert asset["data"]["name"] == "Rejestrator 001" and asset["domain"] == "TEST-QA"
    attachment, = project["data"]["files"].values()
    assert attachment["restricted"] and not attachment["external"]
    original = one(root / "Inputs", "*.png").read_bytes()
    exported = one(root, "Restart-*/Outputs/*.png").read_bytes()
    assert original == exported == decoded["blob"][attachment["digest"]]
    markers = [DEMO_PHRASE, project["name"], "Rejestrator 001", "Zdjęcie QA - 098311", "TEST-QA"]
    count = 0
    for folder in ("Machine", "Files"):
        base = root / folder
        count += no_markers(base, markers)
        for file in base.rglob("*"):
            if file.is_file():
                assert original not in file.read_bytes()
    return dict(revision=project["revision"], assets=1, files=count, photo_bytes=len(original),
                original_verified=True, protected=True)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run acceptance checks without -O")
    operation, *paths = sys.argv[1:]
    if operation in ("0", "1"):
        result = create_older_copy(*map(Path, paths), int(operation))
    else:
        folder, = map(Path, paths)
        result = {"migration": verify_copy, "draft": verify_draft}[operation](folder)
        with (folder / "independent.json").open("x", encoding="utf-8") as file:
            json.dump(result, file)
    print(json.dumps(result))
