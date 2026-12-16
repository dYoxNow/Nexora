"""Independent check of encrypted files and known markers. No memory dumps."""
import sys
import json
from hashlib import sha256
from pathlib import Path
from storage import SAMPLE, one, main_path, read, profile_for, no_markers

KEY = "Żółć • próba 42"
DRAFT = "Zmiana 6572 jedynie DEMO"
NAME = "Projekt testowy K6F230"
SITE = "Północ QA E305"
AUTHOR = "Obsługa D413"


def scan(exe):
    binary = exe.read_bytes()
    markers = [
        SAMPLE, KEY, DRAFT, "DEMO kopia ochronna ą 01", "DEMO kopia ochronna ą 02",
        "ochrona-tylko-DEM0-4581-ą", "Błędna poprzednia fraza",
        "-----BEGIN PRIVATE KEY-----", "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----", "-----BEGIN OPENSSH PRIVATE KEY-----",
        str(Path.home()), "C:\\Users\\", "D:\\NexoraBuild-",
    ]
    encodings = ["utf-8", "utf-16le", "utf-16be"]
    for i, marker in enumerate(markers):
        for codec in encodings:
            assert marker.encode(codec) not in binary, (i, codec)
    for api in (b"VirtualAlloc", b"VirtualLock", b"VirtualUnlock", b"VirtualFree"):
        assert api + b"\0" in binary, api
    return dict(sha256=sha256(binary).hexdigest(), bytes=len(binary),
                probes=len(markers)*len(encodings), hits=0, memory_apis=4)


def widgets(root, name):
    return {i["label"]: i["enabled"] for i in json.loads((root/(name + ".json")).read_bytes())}


def verify(exe, root):
    summary = scan(exe)
    for receipt in [root/"receipt.json", one(root, "Restart-*/receipt.json")]:
        result = json.loads(receipt.read_bytes())
        assert result["ok"] and result["exe"].lower() == summary["sha256"]
    assert json.loads((root/"result.json").read_bytes())["elapsed_ms"] >= 60000
    for name in ["short", "repeated", "large", "same", "cleared", "valid"]:
        assert {"Hasło", "Powtórz hasło", "Utwórz projekt"} <= widgets(root, name).keys()
    assert "Hasło" not in widgets(root, "plain")
    for name in ["cover", "expired"]:
        assert set(widgets(root, name)) == {"Hasło projektu", "Odblokuj", "Zamknij program"}
    assert widgets(root, "pending")["Przejdź do nowej kopii"]
    assert not widgets(root, "discarded")["Przejdź do nowej kopii"]
    restart = receipt.parent
    assert "Password" in widgets(restart, "dialog")
    assert set(widgets(restart, "cover")) == {"Project password", "Unlock", "Close application"}
    file = main_path(root)
    p, _, m = read(file, KEY)
    assert (p["name"], p["site"], p["author"]) == (NAME, SITE, AUTHOR)
    assert not profile_for(root/"Machine", file, p["id"], KEY)["online"]["check_enabled"]
    markers = [KEY, KEY[:-1], DRAFT, NAME, SITE, AUTHOR]
    count = sum(no_markers(root/d, markers) for d in ("Files", "Machine"))
    summary.update(revision=p["revision"], schema=m["schema"], files=count,
                   pending_erased=True, locked_after_idle=True)
    (root/"privacy.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


if __name__ == "__main__":
    args = list(map(Path, sys.argv[1:]))
    print(verify(*args) if len(args) == 2 else scan(*args))
