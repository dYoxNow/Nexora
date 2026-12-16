"""Read the actual GUI project's data and every saved configuration, not the source parser."""
import io
import json
import re
import sys
import zlib
from collections import Counter
from pathlib import Path

import openpyxl
import pypdfium2 as pdfium
from pypdf import PdfReader
from profiles import PLANS, controls, documents, enabled, read, receipts, sha

FILE = 'Vendors-DEMO.nexora'
MARKERS = ('canary-VENDOR-88', 'ignored-only', 'not-retained')
# Source location, normalized key, literal and category. The order here is the
# order of the administrator exports. Text line numbers start at one. Tables
# use one-based data records with no header.
CASES = {
    'routeros': ('MikroTik RouterOS', '7.16.2', [
        (3, 'interface-list'), (5, 'interface-list'), (7, 'address-list'),
        (9, 'firewall'), (10, 'firewall'), (11, 'firewall'), (13, 'firewall'),
        (15, 'firewall'), (17, 'nat'), (19, 'bridge'), (21, 'vlan'),
        (23, 'management'), (24, 'management'), (26, 'logs'), (28, 'time'), (30, 'vpn')]),
    'teltonika': ('Teltonika', 'UCI DEMO 1', [
        (2, 'ipaddr', '192.0.2.1', 'address'), (3, 'proto', 'static', 'address'),
        (5, 'dns', '192.0.2.5', 'address'), (6, 'proto', 'static', 'address'),
        (10, 'ipaddr', '192.0.2.4', 'address')]),
    'wago': ('WAGO', 'PFC DEMO 1', [
        (2, 'address', '2001:db8:0:1::12', 'address'), (3, 'ntpserver', '2001:db8::8', 'time'),
        (6, 'syslogserver', '192.0.2.18', 'logs')]),
    'moxa': ('Moxa', 'NPort DEMO 1', [
        (2, 'baudrate', '9600', 'interface'), (3, 'databits', '8', 'interface'),
        (5, 'parity', 'even', 'interface'), (9, 'mode', 'TCP', 'interface')]),
    'fortinet': ('Fortinet', '7.4 DEMO', [
        (3, 'allowaccess', 'ping https ssh', 'management'),
        (4, 'ip', '192.0.2.1 255.255.255.0', 'address'), (10, 'srcintf', 'LAN', 'firewall'),
        (11, 'dstintf', 'Center', 'firewall'), (12, 'action', 'deny', 'firewall'),
        (13, 'logtraffic', 'all', 'logs')]),
    'cisco': ('Cisco', '17.6', [
        (3, 'ip address', '192.0.2.1 255.255.255.0', 'address'), (4, 'switchport', 'mode access', 'vlan'),
        (5, 'shutdown', '', 'interface'), (7, 'logging', 'host 192.0.2.4', 'logs'),
        (9, 'ntp', 'server 192.0.2.9', 'time')]),
    'mo_csv': ('Moxa', 'NPort DEMO 1', [(1, 'mode', 'TCP', 'interface'), (3, 'localtcpport', '4001', 'interface')]),
    'wa_xml': ('WAGO', 'PFC DEMO 1', [(1, 'ip', '192.0.2.11', 'address'), (1, 'netmask', '255.255.255.0', 'address')]),
    'wa_json': ('WAGO', 'PFC DEMO 1', [(1, 'server', '192.0.2.16', 'time')]),
    'ports': ('Moxa', 'NPort DEMO 1', [(1, 'baudrate', '9600', 'interface')]),
    'clock': ('Moxa', 'NPort DEMO 1', [(1, 'server', '192.0.2.18', 'time')]),
}
SHEETS = {'ports': 'Porty', 'clock': 'Zegar'}
ROS = [
    ('forward', '1', 'transit', 'IPv4', 'enabled', 'accept'),
    ('input', '1', 'router-in', 'IPv4', 'disabled', 'accept'),
    ('input', '2', 'router-in', 'IPv4', 'enabled', 'accept'),
    ('output', '1', 'router-out', 'IPv4', 'enabled', 'drop'),
    ('input', '1', 'router-in', 'IPv6', 'enabled', 'drop'),
    ('srcnat', '1', 'source-translation', 'IPv4', 'implicit', 'masquerade')
]


def clean(data):
    for marker in MARKERS:
        assert marker.encode() not in data and marker.encode('utf-16le') not in data, marker


def inspect_records(source, output, actions):
    p, blocks, _ = read(source / FILE)
    assert p['demo'] and len(blocks['asset']) == 6 and not p['data']['sources'] and not blocks['record']
    assets = blocks['asset']
    workbook = openpyxl.load_workbook(next((source / 'set-book').glob('*.xlsx')), read_only=True)
    for code, sheet in SHEETS.items():
        key = CASES[code][2][0]
        assert workbook[sheet]['C2'].value == key[2]
        assert MARKERS[0] == workbook[sheet]['C3'].value
    workbook.close()
    all_rows = {}
    seen = {}
    for case, (brand, version, expected) in CASES.items():
        new, b, _ = read(output / (case + '.nexora'))
        assert p['id'] == new['id'] and p['revision'] + len(expected) + 1 == new['revision']
        assert b['asset'] == assets and b['snapshot'] == blocks['snapshot'] and not b['blob']
        assert all(b['record'][key] == val for key, val in all_rows.items())
        assert all(new['data']['sources'][key] == val for key, val in seen.items())
        additions = {k: v for k, v in b['record'].items() if k not in all_rows}
        assert len(additions) == len(expected), (case, len(additions), len(expected))
        src, = [v for k, v in new['data']['sources'].items() if k not in seen]
        folder = 'set-book' if case in SHEETS else f'set-{case}'
        infile, = list((source / folder).iterdir())
        assert infile.name == src['name'] and sha(infile.read_bytes()) == src['sha256']
        assert sha((output / 'Interface' / 'Inputs' / folder / infile.name).read_bytes()) == src['sha256']
        assert src['kind'] == brand and src['version'] == version and not src['complete']
        assert src['count'] == len(expected) and src['observed'] == 1797409800000
        assert src['domain'] == 'LAB-01' and src['issues'] and 'częściowy' in src['issues'][0]
        assert src['imported'] > 0
        a, = [a for a in assets.values() if a['data']['vendor'] == brand]
        for r in additions.values():
            assert r['asset'] == a['id'] and r['domain'] == a['domain'] == src['domain']
            assert r['section'] == 'config' and r['source'] == src['id'] and r['at'] == src['observed']
            assert r['data']['vendor'] == brand and r['data']['version'] == version
            assert not r['approved'] and r['revision'] == 1
            assert r['data'].get('sheet', '') == SHEETS.get(case, ''), case
        settings = [r['data'] for r in additions.values()]
        if case == 'routeros':
            ordered = sorted(settings, key=lambda x: int(x['line']))
            assert [(int(s['line']), s['category']) for s in ordered] == expected
            assert [tuple(s[k] for k in ('chain', 'order', 'scope', 'family_ip', 'state', 'action'))
                    for s in ordered if s.get('chain')] == ROS
            assert ordered[5]['in-interface-list-members'] == 'ether1'
            assert ordered[5]['src-address-list-evidence'] == 'declared'
        else:
            assert sorted((int(x['line']), x['setting'], x['value'], x['category']) for x in settings) == sorted(expected), case
        _, path = actions['vendor_' + case]
        enabled(path, 'preview', 'Scal i zapisz')
        enabled(path, 'saved', 'Otwórz dane')
        clean(json.dumps(b, ensure_ascii=False).encode())
        all_rows.update(additions)
        seen[src['id']] = src
        p = new
    assert len(seen) == 11 and len(all_rows) == 46
    assert len({v['sha256'] for v in seen.values()}) == 10
    last = read(output / 'clock.nexora')[:2]
    assert last == read(output / 'again.nexora')[:2] == read(output / 'find.nexora')[:2]
    return all_rows, seen, assets


def cell_values(r, sources, assets):
    d = r['data']
    device = assets[r['asset']]['data']['name']
    src = sources[r['source']]
    first = f"{device}\nLAB-01\n{d['vendor']} • {d['version']}"
    origin = src['name'] + '\n' + src['id'].split('-')[0]
    if d.get('sheet'):
        origin += '\n' + d['sheet']
    origin += '\npoz. ' + d['line']
    scope = d['section_name']
    if scope != d['scope']:
        scope += '\n' + d['scope']
    if d.get('chain'):
        scope += f"\n{d['chain']} • {d['order']}"
    state = {'declared': 'Deklaracja', 'enabled': 'Włączone', 'disabled': 'Wyłączone',
             'implicit': 'Domyślne', 'unknown': 'Brak danych', '': '—'}[d.get('state', '')]
    return [first, origin, scope, d['excerpt'], state]


def audit_and_reports(output, rows, sources, assets):
    p, blocks, _ = read(output / 'audit.nexora')
    assert (p, blocks) == read(output / 'reopen.nexora')[:2]
    assert (p, blocks) == read(output / 'Interface' / 'Inputs' / FILE)[:2]
    assert blocks['asset'] == assets and p['data']['sources'] == sources
    first, second = sorted(blocks['snapshot'].values(), key=lambda s: s['number'])
    assert first['register']['assets'] == assets and not first['register']['records']
    assert second['register']['assets'] == assets and second['register']['sources'] == sources
    assert second['register']['records'] == blocks['record']
    current = {k: v for k, v in blocks['record'].items() if v['section'] == 'config'}
    assert current == rows
    observations = [v for v in blocks['record'].values() if v['section'] == 'finding']
    assert Counter(v['data']['group'] for v in observations) == {'router': 54, 'ksc': 40, 'guidance': 5}
    assert not any(v['data']['result'] == 'PASS' for v in observations)
    assert Counter(v['section'] for v in blocks['record'].values()) == {'finding': 99, 'config': 46, 'change': 46}
    assert all(assets[v['asset']]['data']['vendor'] in {'Fortinet', 'Teltonika', 'MikroTik RouterOS'}
               for v in observations if v['data']['group'] == 'router')
    clean(json.dumps({k: v for k, v in blocks.items() if k != 'blob'}, ensure_ascii=False).encode())
    pages = documents(p, blocks, second, PLANS['Full'], False)
    reviewed = {}
    sorted_rows = sorted(rows, key=lambda uid: (
        assets[rows[uid]['asset']]['data']['name'], sources[rows[uid]['source']]['name'],
        rows[uid]['data'].get('sheet', ''), int(rows[uid]['data']['line']), rows[uid]['data'].get('setting', '')))
    for r in p['reports']:
        kind = r['kind']
        pdf = blocks['blob'][r['pdf']]
        raw_model = zlib.decompress(blocks['blob'][r['model']])
        clean(raw_model)
        clean(pdf)
        model = json.loads(raw_model)
        parsed = PdfReader(io.BytesIO(pdf), strict=True)
        assert not parsed.metadata or not any(parsed.metadata.get(key) for key in ('/Author', '/Producer', '/Creator'))
        assert '/Metadata' not in parsed.trailer['/Root']
        assert not re.search(rb'Nexora|printpdf|[A-Z]:[\\/](?:Users|Windows)', pdf, flags=re.I)
        if kind in ('CFG', 'TECH'):
            section, = [v for v in model['document']['sections'] if v['title'] == 'Konfiguracje po redakcji']
            assert 'częściowy' in section['note']
            assert section['refs'] == sorted_rows, kind
            for uid, values in zip(section['refs'], section['rows'], strict=True):
                expected = cell_values(rows[uid], sources, assets)
                assert values == expected, (values, expected)
        with pdfium.PdfDocument(pdf) as renderer:
            assert len(renderer) == len(parsed.pages) == len(model['pages']) > 0
            for i, (page, display) in enumerate(zip(parsed.pages, model['pages'], strict=True), 1):
                evidence = page.extract_text()
                clean(evidence.encode())
                printed = ''.join(op['Text']['s'] for op in display['ops'] if 'Text' in op)
                assert evidence and ''.join(evidence.split()) == ''.join(printed.split()), (kind, i)
                raster = renderer[i-1].render(scale=1.5).to_pil()
                raster.save(output / f'{kind}-{i:03}.png')
        reviewed[kind] = len(parsed.pages)
    assert pages == sum(reviewed.values())
    return reviewed


def main(source, output):
    actions = receipts(output / 'Interface')
    assert set(actions) == {'fresh', *('vendor_' + k for k in (*CASES, 'again', 'find', 'audit', 'reopen'))}
    rows, sources, assets = inspect_records(source, output, actions)
    pages = audit_and_reports(output, rows, sources, assets)
    _, find = actions['vendor_find']
    assert not [w for w in controls(find, 'empty') if w['label'] == 'Moxa']
    enabled(find, 'found', 'Moxa')
    assert len([w for w in controls(find, 'device') if w['label'].startswith('DEMO Moxa   /')]) == 1
    _, review = actions['vendor_audit']
    items = [w['label'] for w in controls(review, 'filtered') if w['label'].startswith('DEMO Moxa')]
    assert len(items) >= 5 and not [w for w in controls(review, 'filtered')
                                      if w['label'].startswith(('DEMO WAGO', 'DEMO MikroTik', 'DEMO Cisco'))]
    rows_1 = [w['label'] for w in controls(actions['vendor_routeros'][1], 'after')
              if w['label'].startswith('DEMO MikroTik RouterOS') and 'poz.' in w['label']]
    assert [int(r.split('poz. ')[-1]) for r in rows_1] == [3, 5, 7, 9, 10, 11, 13, 15, 17, 19, 21, 23, 24, 26, 28, 30][:len(rows_1)]
    assert len(rows_1) >= 5
    info = dict(exe=actions['fresh'][0]['exe'], actions=sum(r['actions'] for r, _ in actions.values()),
                screens=sum(len(r['screens']) for r, _ in actions.values()), processes=len(actions),
                vendors=6, files=10, sources=len(sources), settings=len(rows), unexpected_passes=0,
                pages=pages, configuration_cells=2*5*len(rows))
    (output / 'summary.json').write_text(json.dumps(info, indent=2), encoding='utf-8')
    print('PASS', json.dumps(info))


if __name__ == '__main__':
    main(*map(Path, sys.argv[1:]))

