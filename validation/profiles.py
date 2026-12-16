"""Independent receipts, project and report checks. Never print adapter data."""
from pathlib import Path
import io, json, sys, zlib
from pypdf import PdfReader
from portable import sha, read, main_path
from preferences import profile

PLANS={
    'Quick':['SUM'],
    'Full':['SUM','TECH','RISK','KSC','CFG','DIFF'],
    'Acceptance':['SUM','ACC','REG','MAP','PLAN'],
    'Ot':['TECH','RISK','WAN','PLAN'],
    'Custom':['INV','SVC','RTR','REQ']
}
PROFILES={'profile_quick':'Quick','profile_full':'Full','profile_accept':'Acceptance','profile_ot':'Ot','profile_custom':'Custom'}
NAMES={'Quick':'Szybki','Full':'Pełny','Acceptance':'Odbiorowy','Ot':'OT','Custom':'Własny'}
CASES=['passive_cancel','passive_resume','passive_tables','passive_check']

def receipts(root):
    data={}
    for folder in [root,*root.glob('Restart-*')]:
        receipt=json.loads((folder/'receipt.json').read_bytes())
        assert receipt['ok'] and receipt['expected']==receipt['actions']
        assert receipt['process']['Exit']==0
        assert receipt['restart']==(folder!=root)
        assert sha((folder/'result.json').read_bytes())==receipt['log'].lower()
        assert sha((Path(__file__).parent/'ui'/(receipt['scenario']+'.json')).read_bytes())==receipt['script'].lower()
        for screen in receipt['screens']:
            assert sha((folder/screen['name']).read_bytes())==screen['sha256'].lower()
        assert receipt['scenario'] not in data
        data[receipt['scenario']]=(receipt,folder)
    assert len({r['exe'] for r,d in data.values()})==1
    return data

def controls(root,shot):
    return [w for w in json.loads((root/(shot+'.json')).read_bytes()) if w['visible']]

def enabled(root,shot,label,expected=True):
    entries=[w for w in controls(root,shot) if w['label']==label]
    assert entries and all(w['enabled']==expected for w in entries),(shot,label,expected)
    return entries[0]['rect']

def checked(root):
    path=main_path(root)
    p,blocks,_=read(path)
    local=profile(root,path,p['id'])
    assert not local['online']['check_enabled']
    snaps=sorted(blocks['snapshot'].values(),key=lambda s:s['number'])
    assert [s['number'] for s in snaps]==list(range(1,1+len(snaps)))
    assert not p['prefs'].get('audit_snapshot')
    return p,local,snaps,blocks

def documents(p,blocks,s,plan,partial):
    assert s['versions']['report_plan'].split()==plan
    assert s['incomplete']==s['local']['incomplete']==partial
    issued=[r for r in p['reports'] if r['snapshot']==s['id']]
    assert [r['kind'] for r in issued]==plan
    pages=0
    for report in issued:
        model=json.loads(zlib.decompress(blocks['blob'][report['model']]))
        pdf=blocks['blob'][report['pdf']]
        assert sha(pdf)==report['pdf']==model['sha256']
        doc=model['document']
        assert doc['demo']==p['demo'] and doc['number']==report['number'] and doc['revision']==report['revision']
        assert any('Zakres' in section['title'] for section in doc['sections'])
        header=dict(row for row in doc['sections'][0]['rows'] if len(row)==2)
        assert ('częściow' in header['Profil i stan'].lower())==partial
        parsed=PdfReader(io.BytesIO(pdf))
        assert not parsed.is_encrypted
        assert len(parsed.pages)==len(model['pages'])>0
        assert all(page.mediabox.width>0 for page in parsed.pages)
        assert report['number'] in parsed.pages[0].extract_text()
        pages+=len(parsed.pages)
    return pages

def training(root,info):
    p,local,snaps,blocks=checked(root)
    active=info['verify_profile'][1]
    scenario=next(k for k in info if k in PROFILES)
    assert set(info)=={scenario,'verify_profile'}
    kind=PROFILES[scenario]
    assert p['demo'] and len(snaps)==4 and snaps[-2]['approved']
    assert local['profile']==snaps[-1]['profile']==kind
    assert len(blocks['asset'])==82 and snaps[-1]['local']==snaps[-2]['local']
    assert snaps[-1]['cutoff']==snaps[-2]['cutoff'] and not p['prefs'].get('audit_stage')
    assert all(c['name']=='Punkt DEMO' for c in snaps[-1]['local']['cards'])
    assert len(p['reports'])==7+len(PLANS[kind])
    enabled(root,'settings','Zastosuj profil')
    if kind=='Custom':
        enabled(root,'empty','Zastosuj profil',False)
        assert local['custom_reports']==PLANS[kind]
    for action in ['Zobacz wyniki','Uzupełnij braki','Otwórz raport']:
        enabled(root,'ready',action)
    enabled(active,'later',NAMES[kind])
    pages=documents(p,blocks,snaps[-1],PLANS[kind],False)
    return dict(case=scenario,profile=kind,plan=PLANS[kind],snapshots=len(snaps),pages=pages)

def passive(root,info):
    assert (root/'.isolation').read_bytes()==b'ui-regression-1'
    p,local,snaps,blocks=checked(root)
    assert not p['demo'] and p['name']=='Badanie syntetyczne' and not p['data']['sources']
    closing='passive_close' in info
    init='passive_close' if closing else 'passive_cancel'
    assert bool(info[init][0].get('native_close'))==closing
    stage=len(info)
    assert 1<=stage<=4 and set(info)=={init,*CASES[1:stage]}
    assert len(snaps)==min(3,stage)
    assert bool(p['prefs'].get('audit_stage'))==(stage==1)
    if stage==1:
        assert p['prefs']['audit_stage']=='interrupted'
    assert local['profile']==('Ot' if stage>=3 else 'Quick')
    assert local['observation_disabled']==(stage>=3)
    assert not list(root.rglob('*.pdf')) and not list(root.rglob('*.csv'))
    enabled(root,'empty','Rozpocznij audyt',False)
    enabled(root,'chosen','Rozpocznij audyt')
    for button in ['Anuluj','Zakończ pomiar','Pracuj w tle']:
        bounds=enabled(root,'sampling',button)
        assert 0<bounds[1]<bounds[3]<=910
    if closing:
        enabled(root,'closing','Zapisz i zamknij')
    else:
        enabled(root,'partial','Wznów w nowym oknie')
        enabled(root,'background','Postęp')
    if stage>=2:
        restart=info['passive_resume'][1]
        enabled(restart,'returned','Wznów w nowym oknie')
        enabled(restart,'sampling','Zakończ pomiar')
    if stage>=4:
        enabled(info['passive_check'][1],'persist','OT  /  Tablice')
    ids=set(local['selection'])
    assert ids and len(ids)==len(local['selection'])
    windows=[]
    for i,s in enumerate(snaps):
        loc=s['local']
        assert {a['guid'] for a in loc['cards']}==ids==set(loc['states'])
        assert not loc['lost'] and not s['register']['sources']
        for k in ('sockets','routes','neighbors'):
            assert all(row['guid'] in ids for row in loc[k])
        assert loc['start']<=loc['end']<=s['cutoff'] and 'file_cutoff' in s['versions']
        assert i==0 or loc['start']>snaps[i-1]['local']['end']
        ms=loc['end']-loc['start']
        if i==2:
            assert not loc['rates'] and loc['recorder'].startswith('Tylko tablice Windows')
            assert set(loc['states'].values())=={'brak danych'}
            assert s['profile']=='Ot' and ms<30_000
        else:
            assert loc['recorder'].startswith('Pasywny test lokalny')
            assert set(loc['rates'])==ids and all(len(series)>0 for series in loc['rates'].values())
            assert set(loc['states'].values())==({'przerwano'} if i==0 else {'tylko liczniki'})
            assert 1000<ms<30_000 and s['profile']=='Quick'
            assert any('Skrócone okno' in msg for msg in loc['issues'])
            assert any('Anulowano.' in msg for msg in loc['issues'])==(i==0)
        pages=documents(p,blocks,s,PLANS[s['profile']],i<2)
        windows.append(dict(profile=s['profile'],ms=ms,streams=len(loc['rates']),partial=s['incomplete'],pages=pages))
    assert len(p['reports'])==sum(len(PLANS[s['profile']]) for s in snaps)
    # Compare copies made after collecting a new window to the immutable
    # documents already found in every archived snapshot.
    older=0
    for path in (root/'Files').rglob('*.nexora'):
        if path==main_path(root):
            continue
        old,backup,_=read(path)
        assert old['id']==p['id'] and old['revision']<p['revision']
        for key,s in backup['snapshot'].items():
            assert blocks['snapshot'][key]==s
            older+=1
        for report in old['reports']:
            assert report in p['reports']
            for field in ('pdf','model'):
                assert blocks['blob'][report[field]]==backup['blob'][report[field]]
    return dict(case=init,windows=windows,adapters=len(ids),archived_comparisons=older,reports=len(p['reports']))

def verify(root):
    info=receipts(root)
    report=training(root,info) if 'verify_profile' in info else passive(root,info)
    report.update(exe=next(iter(info.values()))[0]['exe'],runs=len(info),actions=sum(r['actions'] for r,d in info.values()),screens=sum(len(r['screens']) for r,d in info.values()))
    return report

if __name__=='__main__':
    for directory in sys.argv[1:]:
        folder=Path(directory)
        summary=verify(folder)
        print(json.dumps(summary,ensure_ascii=True))
        with (folder/('validated-profiles-'+str(summary['runs'])+'.json')).open('x',encoding='utf-8') as f:
            json.dump(summary,f,indent=2)

