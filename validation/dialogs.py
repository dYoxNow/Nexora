"""Verify native Common Item Dialog choices independently of GUI actions."""
from pathlib import Path
import json, sys
from portable import read, verify_inventory_csv
def validate(root):
    controls=json.loads((root/"controls.json").read_bytes())
    folder=root/"Rejestry Łódź ä 例"
    source=root/"Przykład ąę ü"/"DEMO-PV-05.nexora"
    dest=folder/"Kontrola Łódź 例.csv"
    assert [(r["Caption"],r["Action"],r["File"]) for r in controls]==[
        ("Otwórz projekt","2",""),("Otwórz projekt","1",source.name),
        ("Zapis dokumentacji","1",dest.name),("Wybierz folder dokumentacji","1",folder.name)]
    assert list(root.rglob("*.csv"))==[dest]
    prefs=json.loads((root/"Machine"/"settings.json").read_bytes())
    assert Path(prefs["plan"]["folder"]).samefile(folder)
    p,d,_=read(source)
    assert p["demo"] and len(d["asset"])==82
    launches=sorted(root.glob("Restart-*/result.json"), key=lambda x:x.stat().st_mtime_ns)
    assert len(launches)==2
    for result in launches:
        assert not json.loads(result.read_bytes())["error"]
    names={widget["label"] for widget in json.loads((launches[-1].parent/"reopen.json").read_bytes())}
    assert any("Analizator 01" in v for v in names)
    assert any("Falownik 01" in v for v in names)
    return dict(native_dialogs=4,unicode_path_matches=True,reopened=True,**verify_inventory_csv(d,dest))
if __name__=="__main__":
    print(validate(Path(sys.argv[1])))
