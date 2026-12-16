"""Independent offline verifier for the shipping EXE analysis path."""
from pathlib import Path
import collections, json, sys, re, zlib
from pypdf import PdfReader
import pypdfium2 as pdfium
from portable import read,sha

def unique(rows):
    a,=rows
    return a

def assert_responses(observed):
    assert observed['synthetic'] and not observed['external_requests']
    keys=collections.Counter(case['case'] for case in observed['policy'])
    expected={
        'baseline':('wifi','IPv4','IT'),
        'ipv6':('wifi','IPv6','IT'),
        'central':('central','IPv4','SCADA'),
        'overlap':('wifi','IPv4','')
    }
    negative={'lost','no_data','unverified','stale','ambiguous','wrong_family','offline','tls_error','timeout',
        'other','portal','wrong_type','redirect','refresh','proxy','duplicate','missing_tls','broken','bad_size'}
    assert set(keys)==negative|set(expected) and set(keys.values())=={1}
    matches=0
    count=0
    for case in observed['policy']:
        name=case['case']
        records=case['items']
        entries=[r['data'] for r in records]
        if name=='no_data':
            assert not records
            continue
        assert len(entries)==(12 if name=='overlap' else 10),(name,len(entries))
        assert len({r['id'] for r in records})==len(entries)
        assert len({(r['guid'],r['family_ip'],r['scope'],r.get('zone','')) for r in entries})==len(entries)
        assert all(r.get('zone')!='FUTURE' and r['result'] in {'UNKNOWN','TARGET_ONLY'} for r in entries)
        assert all(r['result']=='UNKNOWN' for r in entries if r['scope']!='laptop')
        assert [r['scope'] for r in entries if r['result']=='TARGET_ONLY']==(['laptop'] if name in expected else [])
        def find(guid,family='IPv4',scope='laptop',zone=None):
            return unique(r for r in entries if r['guid']==guid and r['family_ip']==family and r['scope']==scope and (zone is None or r['zone']==zone))
        assert 'Blokada' in find('lan')['allowed'] and find('lan')['result']=='UNKNOWN'
        assert 'prywatnych' in find('private')['allowed'] and find('private')['result']=='UNKNOWN'
        assert 'centralę' in find('central')['allowed'] and 'proxy' in find('wifi',scope='router')['required']
        assert 'Blokada' in find('wifi',scope='PLC')['required']
        assert 'Wybrane usługi' in find('wifi','IPv6')['allowed']
        assert 'bezpośrednie' in find('wifi',zone='IT')['allowed']
        for r in entries:
            count+=1
            if r['result']=='TARGET_ONLY':
                assert expected[name]==(r['guid'],r['family_ip'],r['zone'])
                assert 'one.one.one.one' in r['observed'] and '200' in r['observed']
                assert 'Wyłącznie' in r['reason']
                matches+=1
            else:
                assert 'Odpowiedź 200' not in r['observed']
        if name=='overlap':
            assert find('wifi',zone='IT')['result']==find('wifi',zone='OT')['result']=='UNKNOWN'
        if name in ('refresh','redirect'):
            assert 'portal' in find('wifi')['reason']
        if name in ('other','portal','wrong_type','duplicate','missing_tls','broken'):
            assert 'Treść' in find('wifi')['reason']
    assert matches==len(expected)
    return dict(cases=len(keys),rows=count,confirmed_targets=matches,unexpected_confirmations=0,negative_cases=len(negative))

def evidence(root,check):
    p,b,_=read(root/'Controls-DEMO.nexora')
    assert p['demo'] and len(b['snapshot'])==1 and p['name']=='Kontrola decyzji DEMO'
    reg=unique(b['snapshot'].values())['register']
    assert reg['records']==b['record'] and reg['assets']==b['asset']
    def section(k):
        return [r for r in reg['records'].values() if r['section']==k]
    companies={row['data']['name']:row['id'] for row in section('entity')}
    assert set(companies)=={'SPV-A','SPV-B'}
    assert len(b['asset'])==2 and {a['data']['ip'] for a in b['asset'].values()}=={'10.70.10.1'}
    assert {a['domain'] for a in b['asset'].values()}==set(companies)
    first=unique(a['id'] for a in b['asset'].values() if a['domain']=='SPV-A')
    second=unique(a['id'] for a in b['asset'].values() if a['domain']=='SPV-B')
    assert check['excluded']==len(section('public'))==12 and not check['public']['rows']
    assert any(r['data']['type']=='shared' and r['data']['address'].startswith('100.64.') for r in section('public'))
    found=section('finding')
    groups=collections.Counter(r['data']['group'] for r in found)
    assert groups=={'ksc':80,'router':36,'guidance':5},groups
    passed=unique(r for r in found if r['data']['result']=='PASS')
    assert passed['data']['entity']==companies['SPV-A'] and passed['data']['id']=='K.16'
    assert all(r['data']['result']=='MANUAL_REVIEW' for r in found if r['data'].get('entity')==companies['SPV-B'])
    checks=[r for r in found if r['data']['group']=='router']
    assert all(r['data']['result'] not in ['PASS','NOT_APPLICABLE'] for r in checks)
    for r in checks:
        info=r['data']
        for key in ['reference','basis','required','owner','retest','recommendation','reason','due']:
            assert info.get(key),(key,info['id'])
        if r['asset']==second:
            assert 'IT' in info['reason'] and not info['excerpt']
    def router(code):
        return unique(r['data'] for r in checks if r['data']['id']==code and r['asset']==first)
    assert router('R.01')['result']=='PARTIAL'
    assert 'chain=input' in router('R.01')['excerpt'] and 'chain=forward' not in router('R.01')['excerpt']
    assert 'chain=forward' in router('R.16')['excerpt'] and 'chain=input' not in router('R.16')['excerpt']
    assert 'chain=output' in router('R.17')['excerpt'] and 'chain=forward' not in router('R.17')['excerpt']
    cfg=unique(s for s in reg['sources'].values() if s['name']=='edge.rsc')
    assert not cfg['complete'] and cfg['count']==16 and any('32' in i for i in cfg['issues'])
    assert cfg['sha256']==sha((Path(__file__).parent.parent/'fixtures/config.rsc').read_bytes())
    # A parsed statement can be complete even when the export cannot establish effective policy.
    assert sorted(int(r['data']['line']) for r in section('config'))==[3,5,7,9,10,11,13,15,17,19,21,23,24,26,28,30]
    assert all(r['asset']==first and r['source']==cfg['id'] and r['data']['partial']=='no' and not r['approved'] for r in section('config'))
    baseline=unique(r for r in check['policy'] if r['case']=='baseline')
    assert {r['id']:r['data'] for r in baseline['items']}=={r['id']:r['data'] for r in section('internet')}
    assert set(reg['sources']) == {cfg['id']}
    docs={}
    assert len(p['reports'])==4 and {r['kind'] for r in p['reports']}=={'WAN','RTR','REQ','KSC'}
    for r in p['reports']:
        path=root/('DEMO-'+r['kind']+'.pdf')
        assert path.read_bytes()==b['blob'][r['pdf']]
        model=json.loads(zlib.decompress(b['blob'][r['model']]))
        pdf=PdfReader(path)
        assert len(pdf.pages)==len(model['pages'])>0 and sha(path.read_bytes())==model['sha256']
        assert '/Metadata' not in pdf.trailer['/Root']
        assert not pdf.metadata or not any(pdf.metadata.get(k) for k in ('/Creator','/Producer','/Author'))
        assert not re.search(rb'(?:Nexora|printpdf|[A-Z]:[\\/](?:Users|Windows))',path.read_bytes(),flags=re.I)
        lines=[]
        with pdfium.PdfDocument(path) as renderer:
            assert len(renderer)==len(pdf.pages)
            for i,(page,sheet) in enumerate(zip(pdf.pages,model['pages']),1):
                line=page.extract_text()
                reference=''.join(op['Text']['s'] for op in sheet['ops'] if 'Text' in op)
                assert reference and re.sub(r'\s+','',line)==re.sub(r'\s+','',reference),(path.name,i)
                rendered=renderer[i-1].render(scale=1.5).to_pil()
                rendered.save(root/f"{r['kind']}-{i:03}.png")
                assert rendered.width>800 and rendered.height>800
                lines.append(line)
        text=' '.join(lines)
        compact=re.sub(r'\s+','',text)
        assert 'DEMO' in text and 'Nexora' not in text and r['number'] in text
        for prohibited in ['IGNORED','192.0.2.222','NEXORA-DUMMY','visit_scheme','tls=TLS']:
            assert prohibited not in compact
        if r['kind']=='KSC':
            for prohibited in ['192.168.','10.70.','100.64.','192.0.2.','one.one.one.one','1.1.1.1','2001:db8:','SPV-A','SPV-B']:
                assert prohibited not in compact and prohibited not in str(model['document']),prohibited
        docs[r['kind']]=len(pdf.pages)
    for prohibited in ['192.0.2.222','NEXORA-DUMMY','IGNORED','visit_scheme','tls=TLS']:
        assert prohibited not in str(reg) and prohibited not in json.dumps(check)
    return dict(entities=len(companies),assessments=groups,reviewer_confirmed=1,unexpected_passes=0,withheld_public_records=check['excluded'],pages=docs)

def verify(root):
    check=json.loads((root/'observed.json').read_bytes())
    summary=assert_responses(check)
    summary.update(evidence(root,check))
    return summary

if __name__=='__main__':
    root=Path(sys.argv[1])
    summary=verify(root)
    print(json.dumps(summary))
    with (root/'validated.json').open('x') as out:
        json.dump(summary,out,indent=2)

