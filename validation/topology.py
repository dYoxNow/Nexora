"""Independent topology oracle over the real, reopened DEMO project and EXE results.

Measurements are per case and pair of labelled endpoints. Protocol adjacency
and an operator-verified physical cable are evaluated in different classes.
No data from a live adapter is read.
"""
from pathlib import Path
import collections
import json
import sys
from portable import read, sha

T = 1_780_000_000_000
AMBIGUOUS = {'unmanaged', 'ap', 'vm', 'phone', 'single'}
CASES = AMBIGUOUS | {'chain','shared','mib','parallel','disagreement','expired','movement','domain','cycle',
                     'single_neighbour','blocked','next_hop','repeated_prefix','xml_and_cache'}


def pair(a, p, b, q):
    return tuple(sorted(((a, str(p)), (b, str(q)))))


AB = pair('A', 1, 'B', 8)
BC = pair('B', 7, 'C', 8)
AB123 = {pair('A', i, 'B', i) for i in (1, 2, 3)}
AB12 = AB123 - {pair('A', 3, 'B', 3)}
EXPECTED = {
    'physical': {'parallel': AB123, 'disagreement': AB12},
    'protocol': {'chain': {AB, BC}, 'mib': {pair('S','Gi0/3','P',8)}, 'parallel': AB123,
                 'disagreement': AB12, 'movement': {AB}, 'domain': {AB}, 'blocked': {AB},
                 'cycle': {AB, BC, pair('C', 7, 'A', 8)}},
}


def verify(project, folder):
    p, decoded, _ = read(project)
    assert p['demo']
    snapshots = decoded['snapshot']
    assert len(snapshots) == len(CASES)
    assert len(list(folder.glob('snapshot-*.json'))) == len(CASES)
    measured = {category: collections.Counter() for category in EXPECTED}
    output, equiv, unknown = {}, [], 0
    for uid, snap in sorted(snapshots.items(), key=lambda p:p[1]['number']):
        item = json.loads((folder / f'snapshot-{uid}.json').read_bytes())
        name, g = item['case'], item['graph']
        assert name == snap['site'] and name in CASES and name not in output
        assert item['cutoff'] == snap['cutoff'] == T
        links = g['links']
        nodes = g['nodes']
        assert len({l['id'] for l in links}) == len(links)
        present = {'physical': [], 'protocol': []}
        counts = collections.Counter()
        for edge in links:
            a, b = nodes[edge['a']], nodes[edge['b']]
            assert a['domain'] == b['domain'] == edge['domain']
            assert edge['explanation'] and edge['sources'] and edge['at'] <= T
            key = pair(a['name'],edge['port_a'],b['name'],edge['port_b'])
            counts[edge['kind']] += 1
            if edge['kind'] == 'cable' and edge['confidence'] == 'Field':
                assert edge['layer'] == 'Physical'
                rec = snap['register']['records'][edge['id']]
                assert rec['approved'] and all(rec['data'][k] for k in ('checked_on','checked_by','evidence'))
                present['physical'].append(key)
            elif edge['kind'] in ('LLDP', 'CDP') and edge['confidence'] == 'Strong':
                assert len(edge['sources']) >= 2
                present['protocol'].append(key)
            else:
                assert edge['confidence'] != 'Field'
        for category, pairs in present.items():
            target = EXPECTED[category].get(name, set())
            predicted = set(pairs)
            assert len(pairs) == len(predicted), (name,'duplicate',category)
            measured[category].update(tp=len(target & predicted), fp=len(predicted - target), fn=len(target - predicted))
            assert predicted == target, (name, category, target ^ predicted)
        fdb = [l for l in links if l['kind']=='FDB']
        if name == 'chain':
            assert counts['FDB path']==2 and len(fdb)==1
            assert (nodes[fdb[0]['a']]['name'],fdb[0]['port_a']) == ('C','4')
            assert fdb[0]['details']['last_observation']=='true'
        elif name in AMBIGUOUS:
            segments = [n for n in nodes.values() if n['role']=='segment']
            assert len(segments) == (0 if name=='single' else 1)
            assert counts['FDB'] == (1 if name=='single' else 2)
            assert all(l['confidence']=='Unknown' for l in links)
            assert not any(n['role']=='switch' for n in nodes.values())
            assert all('B/7' in l['explanation'] for l in links)
            unknown += 1
            if name!='single':
                equiv.append(sha(json.dumps(g,sort_keys=True).encode()))
        elif name=='shared':
            assert len(fdb)==1 and fdb[0]['port_a']=='Gi0/3'
            assert fdb[0]['details']['vlans']=='10, 20'
            assert len(fdb[0]['sources'])==5
        elif name=='parallel':
            assert counts['lag']==1 and counts['lag_member']==2
            assert any('blocking' in str(l['details']) for l in links)
        elif name=='disagreement':
            assert sum(l['confidence']=='Conflict' for l in links)==3
        elif name=='expired':
            assert all(l['confidence']=='Unknown' for l in links)
            assert [l['port_a'] for l in fdb]==['4']
        elif name in ('movement','domain','cycle','blocked','single_neighbour'):
            assert counts['FDB path']==0 and len(fdb)>=2
            if name=='movement':
                assert sum(l['confidence']=='Conflict' for l in fdb)==2
            elif name=='domain':
                assert len({l['b'] for l in fdb})==2
            elif name=='cycle':
                assert len(fdb)==3 and all(l['confidence']=='Conflict' for l in fdb)
            elif name=='single_neighbour':
                assert sum(l['confidence']=='Probable' and l['kind']=='LLDP' for l in links)==1
        elif name in ('next_hop','repeated_prefix','xml_and_cache'):
            assert counts['route']==4 and counts['ARP/NDP']==2 and counts['cable']==0
            assert len({l['domain'] for l in links if l['kind']=='route'})==2
            assert all('00:11:22:33:44:55' not in nodes[l['b']]['detail'] for l in links if l['kind']=='route')
            if name=='repeated_prefix':
                assert {n['domain'] for n in nodes.values() if n['asset']}=={'East','West'}
            if name=='xml_and_cache':
                assert any(n['asset'] for n in nodes.values()) and not counts['LLDP'] and not counts['FDB']
        output[name] = dict(nodes=len(nodes),links=len(links),physical=len(present['physical']),
                            protocol=len(present['protocol']),conflicts=sum(l['confidence']=='Conflict' for l in links),
                            unknown=sum(l['confidence']=='Unknown' for l in links))
    assert set(output) == CASES and len(set(equiv))==1 and len(equiv)==4
    stats = {}
    for kind, m in measured.items():
        stats[kind] = dict(**m,precision=m['tp']/(m['tp']+m['fp']),recall=m['tp']/(m['tp']+m['fn']))
    stats['ambiguous'] = dict(correct=unknown,total=len(AMBIGUOUS),fraction=unknown/len(AMBIGUOUS))
    stats['conflicting_edges'] = sum(v['conflicts'] for v in output.values())
    print(json.dumps(dict(metrics=stats, cases=output), indent=2))


if __name__ == '__main__':
    verify(*map(Path,sys.argv[1:]))

