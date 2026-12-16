"""Verify durable outcomes in independently opened DEMO project databases and exports."""
import csv, json, sys
from pathlib import Path
from collections import Counter
import openpyxl
from portable import main_path, read

def spreadsheet(dir):
    files = list((dir/"Outputs").glob("*.xlsx"))
    assert len(files)==1
    book = openpyxl.load_workbook(files[0], read_only=True, data_only=False)
    try:
        table = [[str(c.value) if c.value is not None else "" for c in row] for row in book.worksheets[0].rows]
        assert "DEMO" in table[1][1]
        keys = table[4][1:]
        assert len(set(keys))==len(keys)
        return [dict(zip(keys,row[1:],strict=True)) for row in table[5:]]
    finally:
        book.close()

def validate(folder, case):
    path = Path(folder)
    p,b,_ = read(main_path(path))
    assert p["demo"] and len(b["snapshot"])==3
    assert len(p["reports"])==7
    snapshots = {s["number"]:s for s in b["snapshot"].values()}
    original = snapshots[3]["register"]["records"]
    def rows(section):
        return [r for r in b["record"].values() if r["section"]==section]
    n = 0
    if case=="proof_flow":
        rules = rows("requirement")
        assert {r["data"]["id"] for r in rules}=={"ORG.01","ORG.02","ORG.03","ORG.04"}
        assert all(not r["approved"] and r["id"] not in original for r in rules)
        assert not rows("evidence")
        n=len(rules)
    elif case=="assignment":
        task, = [r for r in rows("task") if r["id"] not in original]
        ref,=task["refs"]
        check = b["record"][ref]
        assert check==original[ref] and check["section"]=="check" and check["data"]["id"]=="lan.2"
        for k,field in [("criterion","criterion"),("action","discrepancy"),("retest","action"),("name","name")]:
            assert task["data"][k]==check["data"][field]
        assert task["data"]["due"]=="2027-01-30" and task["data"]["owner"]=="O&M"
        assert task["data"]["state"]=="todo" and len(rows("task"))==5
        n=1
    elif case=="kanban":
        task,=[r for r in rows("task") if r["data"]["name"]=="Potwierdź cztery brakujące tory"]
        copies=[entry["previous_record"] for entry in p["history"] if entry["target"]==task["id"] and entry["previous_record"]]
        assert original[task["id"]]==copies[0]
        assert [(d["revision"],d["data"]["state"])for d in copies+[task]]==[(1,"todo"),(2,"doing"),(3,"review")]
        assert len(rows("task"))==4
        n=3
    elif case=="round":
        checks=[r for r in rows("check") if r["id"] not in original]
        assert len(rows("check"))==24 and len(checks)==5
        assert all(r["data"]["group"]=="scada" and not r["approved"] for r in checks)
        exported=spreadsheet(path)
        assert len(exported)==5 and {r["uuid"] for r in exported}=={r["id"] for r in checks}
        for e in exported:
            src=b["record"][e["uuid"]]["data"]
            for k,v in src.items():
                if v: assert e.get(k)==v,(k,e.get(k),v)
        n=len(checks)
    elif case=="risk_followup":
        task,=[r for r in rows("task") if r["id"] not in original]
        ref,=task["refs"]
        risk=b["record"][ref]
        assert risk==original[ref] and risk["section"]=="risk"
        assert int(risk["data"]["probability"])*int(risk["data"]["impact"])==12
        assert task["data"]["name"]==risk["data"]["name"] and task["data"]["action"]==risk["data"]["action"]
        n=1
    elif case=="differences":
        table=spreadsheet(path)
        for e in table:
            assert e["from_snapshot"]==snapshots[2]["id"] and e["to_snapshot"]==snapshots[3]["id"]
        want=Counter((r["data"]["original_id"],r["domain"],*[r["data"].get(k,"") for k in ("name","field","previous","current","reason")]) for r in rows("change"))
        got=Counter(tuple(r[k] for k in ("uuid","domain","name","field","previous","current","reason")) for r in table)
        assert got==want,(got-want,want-got)
        assert len(table)==54
        n=len(table)
    elif case=="net_details":
        file,=(path/"Outputs").glob("*.csv")
        with file.open(encoding="utf-8-sig",newline="") as stream:
            table=list(csv.DictReader(stream,delimiter=";"))
        local=snapshots[3]["local"]
        guid,=local["rates"]
        card,=local["cards"]
        assert card["guid"]==guid
        for line,rate in zip(table,local["rates"][guid],strict=True):
            for col,key in [("ms","ms"),("rx_tx_packets","packets"),("nonunicast","nonunicast"),("errors","errors"),("drops","drops"),("event","event"),("span_ms","span")]:
                assert line[col]==str(rate[key])
            assert line["name"]==card["name"] and line["guid"]==guid
            for key in ["rx","tx"]:
                assert line[key+"_bit_s"]==format(rate[key],".3f")
        assert len(table)==60
        n=len(table)
    else:
        raise ValueError(case)
    print(json.dumps({"case":case,"revision":p["revision"],"validated":n,"status":"PASS"}))

if __name__=="__main__":
    validate(*sys.argv[1:])

