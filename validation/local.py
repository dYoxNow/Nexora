"""Read the independent Windows comparison, database, PDF and projection.
Output contains counts only. Intended for Test-Local.ps1 results in .private.
"""
from pathlib import Path
from ipaddress import ip_address, ip_interface
from collections import Counter
import json, sys, uuid, zlib, xml.etree.ElementTree as ET
from portable import read, sha
from profiles import documents

def candidate(n):
    if n['state'] in {'Unreachable','Incomplete'} or not n['mac']:
        return False
    value=bytes.fromhex(n['mac'].replace(':',''))
    address=ip_address(n['ip'].split('%')[0])
    return bool(any(value) and not value[0]&1 and not (address.is_multicast or address.is_loopback or address.is_unspecified))

def check_graph(block):
    base=uuid.UUID(block['id'])
    observed=block['local']
    projection=block['topology']
    assert len(projection['links'])==len({r['id'] for r in projection['links']})
    nodes={}
    links=set()
    for c in observed['cards']:
        d='if:{}:{}'.format(c['guid'],c['compartment'])
        if 'vpn' in c:
            w=c['vpn']
            assert uuid.UUID(w['id']).version==4 and not w['binding'] and w['site']==0
            d+=':vpn:'+w['id']
        def node(role,key):
            identifier=str(uuid.uuid5(base,'node/'+d+'/'+role+'/'+key))
            nodes[identifier]=(d,role)
            return identifier
        start=node('Windows','local')
        def edge(layer,kind,end,left='',right='',confidence='Strong'):
            links.add((d,layer,kind,confidence,start,end,left,right))
        prefixes=[ip_interface(addr.split('/')[0].split('%')[0]+'/'+addr.rsplit('/',1)[1]) for addr in c['ips']]
        for address,source in zip(prefixes,c['ips']):
            network=max((a.network for a in prefixes if address.ip in a.network),key=lambda net:net.prefixlen)
            edge('L3','prefix',node('prefix',str(network)),source)
        for n in observed['neighbors']:
            if n['guid']==c['guid'] and candidate(n):
                edge('L2','ARP/NDP',node('ARP/NDP',n['ip']+'|'+n['mac']),confidence='Unknown')
        for r in observed['routes']:
            if r['guid']==c['guid']:
                hop=r['next_hop'] if r['next_hop'] not in ('::','0.0.0.0') else 'on-link'
                edge('L3','route',node('prefix',r['prefix']),'',hop)
        for s in observed['sockets']:
            if s['guid']==c['guid'] and s['state']=='Established' and s['remote']:
                port=s['remote_port']
                edge('Traffic','TCP',node('peer',s['remote']),str(s['port']),str(port) if port is not None else '')
    actual={(r['domain'],r['layer'],r['kind'],r['confidence'],r['a'],r['b'],r['port_a'],r['port_b']) for r in projection['links']}
    present={k:(n['domain'],n['role']) for k,n in projection['nodes'].items()}
    assert present==nodes,('nodes',len(present),len(nodes),len(set(present)^set(nodes)))
    assert links==actual,('links',len(actual),len(links),len(links^actual))
    assert nodes.keys()==block['positions'].keys()
    assert len(set(tuple(x) for x in block['positions'].values()))==len(nodes)
    assert all(r['sources'] for r in projection['links'])
    return dict(nodes=len(nodes),edges=len(links),layers=dict(Counter(r[2] for r in links)))

def verify(directory,previous=None):
    root=Path(directory)
    get=lambda name:json.loads((root/(name+'.json')).read_bytes())
    summary=get('summary')
    exp=get('LocalAudit')
    reopen=get('Reopen')
    proc=get('Process')
    p,b,_=read(root/'Test lokalny.nexora')
    assert summary['sha256'] and not p['demo'] and exp['project']==p['name']=='Test lokalny'
    assert p['id']==exp['id']
    snaps=sorted(b['snapshot'].values(),key=lambda s:s['number'])
    s=snaps[-1]
    obs=exp['local']
    assert s['local']==obs and s['register']==exp['register']
    assert exp['register']['assets']=={} and exp['register']['sources']=={}
    assert not p['prefs'].get('audit_stage') and not obs['lost'] and not summary['errors']
    assert summary['partial']==obs['incomplete']
    assert s['profile']=='Custom' and obs['recorder'].startswith('Pasywny test lokalny')
    assert (len(snaps),len(p['reports']))==(reopen['snapshot_count'],reopen['reports_verified'])
    assert len(p['reports'])==len(snaps)*2
    assert reopen['matching_topology_on_reopen'] and reopen['matching_layout_on_reopen'] and reopen['durable']
    assert not reopen['duplicate_link_ids'] and not reopen['input_sources'] and not reopen['assets']
    pages=documents(p,b,s,['SUM','TECH'],obs['incomplete'])
    technical=next(r for r in p['reports'] if r['snapshot']==s['id'] and r['kind']=='TECH')
    assert b['blob'][technical['pdf']]==(root/'LocalAudit.pdf').read_bytes()
    svg=ET.parse(root/'LocalTopology.svg')
    assert svg.getroot().tag.endswith('svg')
    assert proc['peak_working_set']>=exp['peak_working_set']>0
    assert not summary['elevated']
    assert set(r['guid'] for r in obs['sockets']).issubset(obs['states'])
    assert all(r['ip'] in ('::','0.0.0.0') and r['remote'] is None for r in obs['review'])
    assert all(r['ip'] not in ('::','0.0.0.0') and r['guid'] for r in obs['sockets'])
    assert not any(c['guid']=='' for c in obs['cards'])
    group={c['guid'] for c in obs['cards']}
    assert group==set(obs['states'])==set(obs['rates'])
    assert len(group)==summary['cards']==len(summary['interfaces'])
    for k in ('sockets','routes','neighbors'):
        assert all(r['guid'] in group for r in obs[k])
    for c,view in zip(obs['cards'],summary['interfaces']):
        guid=c['guid']
        rates=obs['rates'][guid]
        good=[r for r in rates if not r['event']]
        assert all(r['ms']>=r['span'] for r in rates)
        assert all(r['rx']>=0 and r['tx']>=0 and r['span']>0 for r in good)
        assert sum(r['span'] for r in rates)>=summary['windowSeconds']*1000-250
        assert view['sampleState']==obs['states'][guid]==('tylko liczniki' if good else 'brak danych')
        assert len(good)==view['valid'] and len(rates)==view['samples']
        for k in ('routes','neighbors'):
            assert view[k]==sum(x['guid']==guid for x in obs[k])
        assert view['tcp']+view['udp']==sum(x['guid']==guid for x in obs['sockets'])
    assert sum(c['valid'] for c in summary['interfaces'])==summary['valid']
    assert sum(c['samples'] for c in summary['interfaces'])==summary['intervals']
    if summary['scope']=='two':
        assert len(group)==2 and all(c['status']==1 for c in obs['cards'])
    if summary['scope']=='ethernet':
        assert len(group)==1 and obs['cards'][0]['physical']
    if summary['scope']=='vpn':
        assert group and all(c['status']==1 and c['addresses_ok'] and c.get('vpn') and not c['physical'] for c in obs['cards'])
        for key in ('VPN .NET begin','VPN .NET end'):
            assert summary['checks'][key]==dict(exe=len(group),windows=len(group),exe_only=0,windows_only=0)
        assert not any(r['data'].get('result')=='TARGET_ONLY' for r in exp['register']['records'].values())
        for entry in p['reports']:
            if entry['snapshot']==s['id']:
                model=json.loads(zlib.decompress(b['blob'][entry['model']]))['document']
                assert any(section['title']=='VPN i trasy tuneli' and len(section['rows'])==len(group) for section in model['sections'])
    if summary['scope']=='active':
        assert all(c['status']==1 for c in obs['cards'])
    result=check_graph(exp)
    if previous:
        older=Path(previous)
        prior=json.loads((older/'LocalAudit.json').read_bytes())
        q,backup,_=read(older/'Test lokalny.nexora')
        assert (p['id'],len(snaps))==(q['id'],1+len(backup['snapshot']))
        for key,snapshot in backup['snapshot'].items():
            assert b['snapshot'][key]==snapshot
        for report in q['reports']:
            assert report in p['reports'] and b['blob'][report['pdf']]==backup['blob'][report['pdf']]
        common=set(prior['positions'])&set(exp['positions'])
        if summary['scope']=='vpn':
            assert not common
            assert not {c['vpn']['id'] for c in prior['local']['cards']} & {c['vpn']['id'] for c in obs['cards']}
        else:
            assert common
        assert reopen['shared_node_ids_vs_prior']==len(common)
        result.update(shared=len(common),unchanged=sum(exp['positions'][k]==prior['positions'][k] for k in common))
    report=(root/'LocalValidation.md').read_text(encoding='utf-8-sig')
    for filename in ['LocalAudit.pdf','LocalAudit.json','LocalTopology.svg','Test lokalny.nexora','Reopen.json','Process.json']:
        assert sha((root/filename).read_bytes()).upper() in report
    result.update(snapshots=len(snaps),pages=pages,samples=summary['intervals'],valid=summary['valid'],adapters=len(group),sha=summary['sha256'],divergences={k:[v['exe_only'],v['windows_only']] for k,v in summary['checks'].items() if v['exe_only'] or v['windows_only']})
    return result

if __name__=='__main__':
    data=verify(*sys.argv[1:])
    print(json.dumps(data,ensure_ascii=True))
    with (Path(sys.argv[1])/'Validated.json').open('x') as out:
        json.dump(data,out,indent=2)

