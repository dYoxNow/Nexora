"""Ed25519 inputs signed by libsodium independently of the EXE. DEMO only."""
from pathlib import Path
from base64 import b64encode,b64decode
import json,sys
from nacl.signing import SigningKey,VerifyKey
from portable import read,sha,main_path
from profiles import receipts,enabled,controls
PREFIX=b'NEXORA-PACK\0v1\0'
PUBLIC='iEuIV/TqoWE8YVBNs01L6vNGUXoOMd483dTZtCAdnQs='
MARK='48cca97f8993ffaebcac9728d7f94f7144f18090d329d9370a7dfc42db38d14d'
def encode(value):
    return b64encode(value).decode('ascii')

def generate(dir):
    dir.mkdir(exist_ok=False)
    fixture=(Path(__file__).parent.parent/'fixtures/update.json').read_bytes()
    # Published synthetic values from tests/pack.rs. Never use as real credentials.
    key=SigningKey(bytes([33])*32)
    assert encode(bytes(key.verify_key))==PUBLIC and sha(bytes(key.verify_key))==MARK
    for name in ['valid','modified','unsupported','weak','upgrade','switched','forbidden','older','future','broken']:
        data=json.loads(fixture)
        if name in ('upgrade','switched'):
            data['version']=2
            data['entries'][1]['fields']['name']='Weryfikacja czujnika DEMO'
            data['entries'][2]['fields']['pl']='Numer stacji'
            data['entries'][3]['fields']['model']='X-2'
        if name=='forbidden':
            data['entries'][0]['fields']['script']='ignored'
        if name=='unsupported':
            data['entries'][0]['kind']='executable'
        if name=='future':
            data['issued']='2999-05-10'
        if name=='older':
            data['version']=0
        body=fixture if name=='valid' else json.dumps(data,ensure_ascii=False).encode()
        signing=SigningKey(bytes([23])*32) if name=='switched' else key
        sig=signing.sign(PREFIX+body).signature
        if name=='modified':
            body+=b' '
        if name=='broken':
            sig=bytes([sig[0]^0x80])+sig[1:]
        pk=bytes(32) if name=='weak' else bytes(signing.verify_key)
        env=dict(format='nexora-pack/1',key=encode(pk),body=encode(body),signature=encode(sig))
        with (dir/(name+'.nexora-pack')).open('x') as out:
            json.dump(env,out,indent=2)
    print("DEMO Ed25519",MARK)

if __name__=='__main__' and sys.argv[1]=='generate':
    generate(Path(sys.argv[2]))

ERRORS={
 'update_tamper':'Podpis nieprawidłowy',
 'update_signature':'Podpis nieprawidłowy',
 'update_replay':'jest już ta lub nowsza',
 'update_weak':'Odrzucono klucz',
 'update_schema':'Pakiet może zawierać tylko',
 'update_field':'Niedozwolony klucz',
 'update_older':'Błędny kanał',
 'update_future':'Błędny kanał',
 'update_substitution':'Kanał ma innego wydawcę'
}
STAGES=['update_trust','update_use','update_en',*ERRORS,'update_upgrade','update_rollback','update_remove','update_final']
def signing(path,fixture):
    body=json.loads(path.read_bytes())
    raw=b64decode(body['body'],validate=True)
    pk=b64decode(body['key'],validate=True)
    assert body['key']==PUBLIC and sha(pk)==MARK and body['format']=='nexora-pack/1'
    assert VerifyKey(pk).verify(PREFIX+raw,b64decode(body['signature'],validate=True))==PREFIX+raw
    assert raw==fixture.read_bytes()
    print('Publisher signature verified independently.')

def fields(r):
    return sha(json.dumps(r,separators=(',',':'),ensure_ascii=False).encode())
def review(root,stage):
    import uuid
    info=receipts(root)
    idx=STAGES.index(stage)
    if stage=='update_final':
        assert set(info)==set(STAGES)|{'fresh'}
    assert stage in info
    _,ui=info[stage]
    p,b,_=read(main_path(root))
    project=uuid.UUID(p['id'])
    assert p['demo'] and len(p['reports'])==7 and len(b['snapshot'])==3
    settings=json.loads((root/'Machine'/'settings.json').read_bytes())
    revoked=stage in ('update_rollback','update_remove','update_final')
    assert settings.get('trusted_keys',[])==([] if revoked else [PUBLIC])
    assert not p.get('prefs',{}).get('trusted_keys')
    received=p['updates']
    expected=1 if idx<STAGES.index('update_upgrade') else 2
    assert [u['release'] for u in received]==list(range(1,expected+1))
    revert_count=2 if stage in ('update_remove','update_final') else int(revoked)
    assert [u['release'] for u in received if u['reverted']>0]==([2] if revert_count==1 else ([1,2] if revert_count==2 else []))
    active=expected-revert_count
    if revert_count:
        assert all(u['reverted_by']==p['author'] and u['reverted']>=u['applied'] for u in received if u['reverted'])
    types=dict(rule='requirement',catalog='catalog',template='template',translation='translation')
    installed={k:r for k,r in b['record'].items() if r['domain']=='pack.DEMO'}
    assert len(installed)==(4 if active else 0)
    for u in received:
        assert u['channel']=='DEMO' and u['key']==PUBLIC and u['author']==p['author']
        raw=b['blob'][u['digest']]
        assert sha(raw)==u['digest']
        env=json.loads(raw)
        assert env['key']==PUBLIC and env['format']=='nexora-pack/1'
        body=b64decode(env['body'],validate=True)
        assert VerifyKey(b64decode(PUBLIC)).verify(PREFIX+body,b64decode(env['signature'],validate=True))==PREFIX+body
        data=json.loads(body)
        assert data['version']==u['release'] and data['name']==u['name'] and data['issued']==u['issued']
        assert len(u['installed'])==len(data['entries'])==4
        for item in data['entries']:
            rowid=str(uuid.uuid5(project,'update/DEMO/'+item['kind']+'/'+item['id']))
            assert rowid in u['installed']
            if u['release']==2:
                previous=u['before'][rowid]
                assert previous['data']['version']=='1' and previous['data']['pack_digest']==received[0]['digest']
                assert previous['revision']==1 and previous['approved']==(item['kind']!='rule')
            if active!=u['release']:
                continue
            r=installed[rowid]
            changed=item['kind']=='rule' and active==2
            assert r['data']==dict(item['fields'],id='DEMO.'+item['id'],version=str(active),pack_digest=u['digest'])
            assert r['section']==types[item['kind']]
            assert r['approved']==(item['kind']!='rule' or changed)
            assert (u['installed'][rowid]!=fields(r))==changed
            assert r['revision']==(4 if revert_count and item['kind']=='rule' else 3 if revert_count or changed else active)
    if stage=='update_trust':
        enabled(ui,'untrusted','Zastosuj pakiet',False)
        assert not any(w['label']=='Zaufaj kluczowi' for w in controls(ui,'weak'))
        enabled(ui,'correct','Zaufaj kluczowi',False)
        enabled(ui,'confirm','Zaufaj kluczowi')
        enabled(ui,'verified','Zastosuj pakiet')
        enabled(ui,'applied','Wycofaj aktualizację')
    else:
        asset,=[a for a in b['asset'].values() if a['data'].get('name')=='Próba pakietu 01']
        assert asset['data']['model']=='X-1' and asset['data']['vendor']=='DEMO'
        assert asset['data']['sensor_code']=='P01' and not asset['data'].get('ip') and asset['data']['role']=='meter'
        added,=[r for r in b['record'].values() if r['section']=='check' and r['data'].get('id')=='DEMO.T01']
        assert added['data']['version']=='1' and added['data']['result']=='UNKNOWN' and not added['approved']
        assert added['data']['device']=='Czujnik DEMO'
        assert len([r for r in b['record'].values() if r['section']=='check' and r['data'].get('round')==added['data']['round'] and r['data'].get('group')=='pv'])==6
    if stage=='update_use':
        for name in ('alias','columns'):
            enabled(ui,name,'Oznaczenie czujnika')
    if stage=='update_en':
        for name in ('alias','custom'):
            enabled(ui,name,'Sensor tag')
        assert settings['lang']=='pl'
    if stage in ERRORS:
        assert any(ERRORS[stage] in w['label'] for w in controls(ui,'rejected'))
        assert all('Zastosuj pakiet'!=w['label'] for w in controls(ui,'rejected'))
        assert all(ERRORS[stage] not in w['label'] for w in controls(ui,'status'))
    if stage=='update_upgrade':
        enabled(ui,'preview','Zastosuj pakiet',False)
        enabled(ui,'accepted','Zastosuj pakiet')
        enabled(ui,'fieldcheck','Numer stacji')
    if stage=='update_rollback':
        assert any('Wycofaj najpierw' in w['label'] for w in controls(ui,'blocked'))
        enabled(ui,'review','Wycofaj',False)
        enabled(ui,'accepted','Wycofaj')
        enabled(ui,'denied','Zastosuj pakiet',False)
        enabled(ui,'fieldcheck','Oznaczenie czujnika')
    if stage=='update_remove':
        enabled(ui,'still_denied','Zastosuj pakiet',False)
        enabled(ui,'clean','Wycofaj')
        enabled(ui,'fieldcheck','sensor_code')
    if stage=='update_final':
        enabled(ui,'former','sensor_code')
        assert all(w['label'] not in ['Usuń zaufanie','Wycofaj aktualizację'] for w in controls(ui,'history'))
    out=dict(stage=stage,revision=p['revision'],signed=len(received),active=active,records=len(installed),
             reports=[r['pdf'] for r in p['reports']],snapshots=sorted(b['snapshot']),
             assets=sorted(b['asset']),checks=sorted(k for k,r in b['record'].items() if r['section']=='check'),
             sheet=sha((root/'Machine'/'settings.json').read_bytes()))
    for name in ('update_trust','update_use'):
        if name in info and name!=stage and (info[name][1]/'checked-database.json').is_file():
            last=json.loads((info[name][1]/'checked-database.json').read_bytes())
            assert out['reports']==last['reports'] and out['snapshots']==last['snapshots']
            if name=='update_use':
                assert out['assets']==last['assets'] and out['checks']==last['checks']
                if stage in ERRORS: assert out['revision']==last['revision']
    with (ui/'checked-database.json').open('x') as output:
        json.dump(out,output,indent=2)
    if stage=='update_final':
        assert all((info[name][1]/'checked-database.json').is_file() for name in STAGES)
        print(json.dumps(dict(processes=len(info),actions=sum(r['actions'] for r,_ in info.values()),
            screenshots=sum(len(r['screens']) for r,_ in info.values()),rejected=len(ERRORS),active=active,aliases=3,rollbacks=revert_count)))
    else:
        print(stage,'verified',active,'active, revision',p['revision'])
if __name__=='__main__' and sys.argv[1]=='verify':
    review(Path(sys.argv[2]),sys.argv[3])
if __name__=='__main__' and sys.argv[1]=='signature':
    signing(Path(sys.argv[2]),Path(sys.argv[3]))
