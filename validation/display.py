"""Independent window dimensions, section presence, keyboard focus, PDF column and database check."""
import json
from pathlib import Path
import sys
from PIL import Image
from portable import sha, read, main_path


def validate(folder: Path) -> dict:
    load = lambda path: json.loads(path.read_bytes())
    receipt = load(folder / "receipt.json")
    assert receipt["ok"] and receipt["actions"] == receipt["expected"]
    script = Path(__file__).parent / "ui" / (receipt["scenario"]+".json")
    assert receipt["script"].lower() == sha(script.read_bytes())
    spec = load(script)
    assert receipt["log"].lower() == sha((folder / "result.json").read_bytes())
    width, height = spec["size"]
    en = spec["lang"] == "en"
    label = lambda a, b: b if en else a
    scale = spec.get("scale", 100)/100
    expected = {s["shot"] for s in spec["steps"] if "shot" in s}
    assert {q["name"] for q in receipt["screens"]} == {v+".png" for v in expected}
    screens = {}
    for q in receipt["screens"]:
        img = folder / q["name"]
        assert sha(img.read_bytes()) == q["sha256"].lower()
        with Image.open(img) as view:
            assert view.size == (width, height), (img.name, view.size, spec["size"])
            view.verify()
        screens[img.stem] = load(img.with_suffix(".json"))
    def in_bounds(row):
        x1, y1, x2, y2 = row["rect"]
        return (row["visible"] and 0 <= x1 < x2 <= (width+1)/scale
                and 0 <= y1 < y2 <= (height+1)/scale)
    def visible(scene, name):
        return [r for r in screens[scene] if in_bounds(r) and r["label"].startswith(name)]
    compact = "narrow" in receipt["scenario"]
    focused = {
        "search": label("Szukaj projektu", "Find project"),
        "reverse": None,
        "create": label("Nazwa projektu", "Project name"),
        "fields": label("Autor dokumentacji", "Document author"),
    }
    if compact:
        focused.update(protect="Szyfruj projekt", path="Wybierz folder",commit="Utwórz projekt")
    else:
        focused.update(map=label("Szukaj węzła", "Find node"),items=label("Szukaj w rejestrze","Search register"),
                       audit=label("Szukaj w wynikach","Search results"),reports=label("Tytuł, numer","Title, number"))
    evidence = {}
    for part, title in focused.items():
        current = [r for r in screens[part] if r["focus"]]
        assert len(current)==1 and in_bounds(current[0]), (part, current)
        if title:
            assert current[0]["label"].startswith(title), (part, current[0]["label"], title)
        else:
            assert current[0]["label"] in ("Nowy projekt","Importuj dokumentację","New project","Import documentation")
        evidence[part] = current[0]["label"]
    for title in [label("Otwórz projekt","Open project"),label("Importuj dokumentację","Import documentation"),label("Nowy projekt","New project")]:
        assert visible("start",title),title
    for title in [label("Rozpocznij audyt","Start audit"),"Nmap  ","XML  ",label("Interfejsy Windows • DEMO","Windows interfaces • DEMO")]:
        assert visible("dashboard", title), title
    if not compact:
        for part in ["sources","integrations","settings","help","notices","return"]:
            assert visible(part,label("Zapisano o","Saved at")),part
        for tab in ["Internet", "Nmap / XML", label("Pakiety offline", "Offline packages")]:
            assert visible("return", tab)
    x = [r["rect"][2] for r in screens["reports"] if r["label"]=="PDF"]
    assert x and max(x) - min(x) < 1 and max(x)*scale < width, x
    project, objects, _ = read(main_path(folder))
    assert project["demo"] and len(objects["asset"])==82 and len(objects["snapshot"])==3
    assert len(project["reports"])==7 and sum(r["approved"] for r in project["reports"])==1
    if compact:
        assert visible("shelf","PDF") and visible("review","Zapisz plik")
        assert len(visible("shelf","Protokół odbioru"))==1
        assert [r["label"] for r in screens["filtered"] if r["label"]=="PDF"] == ["PDF"]
        files=list(folder.glob("Outputs/*"))
        assert len(files)==1 and files[0].suffix==".pdf"
        assert sha(files[0].read_bytes()) in {r["pdf"] for r in project["reports"] if r["kind"]=="ACC"}
    else:
        assert not list(folder.glob("Outputs/*"))
    result = dict(size=spec["size"], percent=spec.get("scale",100), lang=spec["lang"], theme=spec["theme"],
                  focus=evidence, documents=len(project["reports"]), actions=receipt["actions"],
                  screens=len(screens), column_drift=max(x)-min(x), exe=receipt["exe"])
    (folder/"display.json").write_text(json.dumps(result, indent=2, ensure_ascii=False),encoding="utf-8")
    print("PASS",receipt["scenario"], str(width)+"x"+str(height), len(focused), "visible focus positions",
          len(screens),"images,",len(x),"PDF controls aligned")
    return result


if __name__=="__main__":
    for directory in sys.argv[1:]:
        validate(Path(directory))
