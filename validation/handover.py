"""Local DEMO only. Inspect the entire workbook container and the two review gates."""
import csv
import json
import sys
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

import openpyxl
from profiles import controls, enabled, read, receipts, sha


def export_buttons(folder, shot, expected):
    widgets = controls(folder, shot)
    # The register underneath the modal also exposes a CSV shortcut.
    xlsx = [w for w in widgets if w['label'] == 'XLSX']
    assert len(xlsx) == 1
    row_y = xlsx[0]['rect'][1]
    matches = [w for w in widgets if w['label'] in ('CSV', 'XLSX')
               and abs(w['rect'][1] - row_y) < 2]
    assert len(matches) == 2 and all(w['enabled'] == expected for w in matches), (shot, matches)


def verify(source, root):
    fixture = source / 'Public-DEMO.nexora'
    ui = root / 'Interface'
    actions = receipts(ui)
    assert set(actions) == {'fresh', 'public_export', 'public_reopen'}
    assert sha(fixture.read_bytes()) == sha((ui / 'Inputs' / fixture.name).read_bytes())
    p, blocks, _ = read(fixture)
    entities = {r['data']['name']: k for k, r in blocks['record'].items() if r['section'] == 'entity'}
    assert p['demo'] and len(entities) == 2
    assert sum(r['section'] == 'public' for r in blocks['record'].values()) == 33
    alfa, beta = entities['ALFA DEMO'], entities['BETA DEMO']
    expected = [['Podmiot UUID', 'Rodzaj zasobu', 'Zakres lub domena']] + sorted([
        [alfa, 'Domena', 'one.one.one.one'],
        [alfa, 'IPv4', '1.0.0.1–1.0.0.10'],
        [alfa, 'IPv4', '1.1.1.0/24'],
        [beta, 'IPv6', '2606:4700:4700::1111'],
    ])
    _, folder = actions['public_export']
    for shot in ['review', 'guard']:
        export_buttons(folder, shot, False)
    for shot in ['accepted', 'returned', 'both']:
        export_buttons(folder, shot, True)
    for shot in ['file', 'csv']:
        enabled(folder, shot, 'Zapisz plik', False)
    _, again = actions['public_reopen']
    for shot in ['guard', 'second', 'rejected', 'last']:
        export_buttons(again, shot, False)
    enabled(again, 'file', 'Save file', False)
    assert not list((again / 'Outputs').glob('*'))
    outputs = folder / 'Outputs'
    assert len(list(outputs.iterdir())) == 2
    book = next(outputs.glob('DEMO-*.xlsx'))
    text = next(outputs.glob('DEMO-*.csv'))
    with text.open(encoding='utf-8-sig', newline='') as f:
        assert list(csv.reader(f, delimiter=';')) == expected
    wb = openpyxl.load_workbook(book, read_only=True, data_only=False)
    assert wb.sheetnames == ['Wykaz pomocniczy']
    assert 'DEMO' in wb.properties.title
    assert not wb.properties.creator and not wb.properties.lastModifiedBy
    sheet = wb.active
    assert sheet.max_row == 9 and sheet.max_column == 4
    assert 'DEMO' in sheet['B2'].value and '4 ' in sheet['B3'].value
    assert [list(row[1:]) for row in list(sheet.values)[4:]] == expected
    assert not any(c.data_type == "f" for row in sheet for c in row)
    wb.close()
    forbidden = ['192.168', '10.77.0.15', '10.3.4.', '02:ff:ee:', '02:00:00:', '100.65.',
                 '.arpa', '1.0.0.19', '10.0.0.', 'Recenzent', 'ALFA DEMO', 'BETA DEMO',
                 'Nie eksportować', 'Lokalizacja', 'Zespół', 'Nexora', 'Karta pomocnicza',
                 'Kontrola DEMO', 'www.cloudflare.com', '192.0.2.', 'gateway.lan', 'C:\\Users\\']
    strings = [text.read_text(encoding='utf-8-sig')]
    with zipfile.ZipFile(book) as container:
        assert container.testzip() is None
        parts = container.namelist()
        assert len(set(parts)) == len(parts)
        for part in parts:
            assert part.endswith(('.xml', '.rels'))
            raw = container.read(part)
            root_node = ET.fromstring(raw)
            strings.extend([part, raw.decode('utf-8'), ''.join(root_node.itertext())])
            for elem in root_node.iter():
                assert elem.get('TargetMode') != 'External'
                strings.extend(elem.attrib.values())
    contents = '\n'.join(strings).casefold()
    assert not [item for item in forbidden if item.casefold() in contents]
    report = dict(exe=actions['fresh'][0]['exe'], actions=sum(r['actions'] for r, _ in actions.values()),
                  screens=sum(len(r['screens']) for r, _ in actions.values()), processes=len(actions),
                  source_rows=33, included=4, duplicate=1, excluded=28, cells=12, inspected_xml=len(parts),
                  forbidden=len(forbidden), files={f.name: sha(f.read_bytes()) for f in [book, text]})
    (root / 'summary.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    print('PASS', json.dumps(report))


if __name__ == '__main__':
    verify(*map(Path, sys.argv[1:]))

