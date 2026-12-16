"""Verify the decisions shown by the EXE, the IT export and the fresh offline replay."""
import json,re,sys
from pathlib import Path
from profiles import receipts,documents,PLANS,controls,enabled
from audits import spreadsheet
from portable import read

def review(root):
    base=root/'Interface'
    actions=receipts(base)
    assert set(actions)=={'fresh','controls_review','controls_reopen'}
    process=json.loads((root/'analysis-process.json').read_bytes())
    assert process['exe']==actions['fresh'][0]['exe'] and process['process']['Exit']==0
    before=root/'Analysis'/'Controls-DEMO.nexora'
    after=base/'Inputs'/'Controls-DEMO.nexora'
    p0,b0,_=read(before)
    p,b,_=read(after)
    assert p0['id']==p['id'] and p['demo'] and b0['asset']==b['asset']
    _,ui=actions['controls_review']
    _,again=actions['controls_reopen']
    for src in (ui,again):
        for s in ('A','B'):
            enabled(src,'evidence','R.01   /   Router SPV-'+s)
            enabled(src,'evidence','K.16   /   SPV-'+s)
    enabled(ui,'it','Eksportuj wymagania dla IT')
    assert not any(w['label'] in ('CSV','XLSX') or 'Potwierdzam podmioty' in w['label'] for w in controls(ui,'public'))
    assert any(w['label'] in ('100.64.71.4','192.168.10.0/24','one.one.one.one','1.1.1.1') for w in controls(ui,'public'))
    expected={r['id']:r for r in b0['record'].values() if r['section']=='finding' and r['data']['group']=='router'}
    actual=spreadsheet(ui)
    assert len(expected)==len(actual)==36 and {r['uuid'] for r in actual}==set(expected)
    values=0
    for exported in actual:
        original=expected[exported['uuid']]
        assert exported['asset_uuid']==original['asset'] and exported['domain']==original['domain']
        assert exported['revision']==str(original['revision'])
        assert exported['ot_section']=='finding' and exported['ot_time']==str(original['at'])
        assert exported['ot_author']==original['author'] and exported['ot_updated']==str(original['modified'])
        assert exported['ot_schema']=='OTREG1' and exported['ot_approved']=='false'
        assert set(filter(None,re.split(r'[;,\s]+',exported['refs'])))==set(original['refs'])
        for key,value in original['data'].items():
            assert exported[key]==value,(key,exported[key],value)
            values+=1
    assert len(b['snapshot'])==2 and len(b0['snapshot'])==1
    s0,s1=sorted(b['snapshot'].values(),key=lambda s:s['number'])
    assert [s0['number'],s1['number']]==[1,2] and s0==b0['snapshot'][s0['id']]
    assert s1['local']==s0['local'] and s1['cutoff']==s0['cutoff']
    assert len(p['reports'])==10 and p['reports'][:4]==p0['reports']
    for report in p0['reports']:
        for k in ('pdf','model'):
            assert b0['blob'][report[k]]==b['blob'][report[k]]
    assert s1['profile']=='Full' and not p['prefs'].get('audit_stage')
    pages=documents(p,b,s1,PLANS['Full'],False)
    previous=s0['register']['records']
    current=s1['register']['records']
    assert current==b['record']
    def targets(reg):
        return [r['data']['result'] for r in reg.values() if r['section']=='internet']
    assert targets(previous).count('TARGET_ONLY')==1 and targets(current)==['UNKNOWN']*10
    for id_,original in expected.items():
        assert original['data']['result']==current[id_]['data']['result']
    rows=[r for r in current.values() if r['section']=='finding' and r['data']['result']=='PASS']
    assert len(rows)==1 and rows[0]['data']['id']=='K.16'
    return dict(processes=len(actions),actions=sum(r['actions'] for r,_ in actions.values()),
                screenshots=sum(len(r['screens']) for r,_ in actions.values()),
                export_rows=len(expected),export_values=values,kept_reports=len(p0['reports']),
                new_reports=6,replayed_pages=pages,assumed_https_results=0)
if __name__=='__main__':
    root=Path(sys.argv[1])
    summary=review(root)
    print(json.dumps(summary))
    with (root/'validated-ui.json').open('x') as out:
        json.dump(summary,out,indent=2)
