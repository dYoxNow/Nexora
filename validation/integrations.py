"""Verify the settings dialogue without resolving or connecting to any host."""
import json
from pathlib import Path
import sys

from portable import main_path, read, sha
from profiles import controls, enabled, receipts

CF = 'one.one.one.one'
ONLINE = {'check_enabled', 'check_approval', 'check_host', 'check_addr', 'check_guid',
          'check_status', 'check_digest', 'check_dns'}


def settings(root):
    path = main_path(root)
    data, blocks, _ = read(path)
    assert not data['demo'] and not any(blocks[s] for s in ('snapshot', 'asset', 'record'))
    key = str(path.resolve()).encode('utf-16le')
    tag = sha(('local/1/' + data['id']).encode() + b'\0' + len(key).to_bytes(8, 'little') + key)
    local = json.loads((root / 'Machine' / 'Profiles' / tag).read_bytes())
    for item in root.rglob('*.nexora'):
        project, objects, _ = read(item)
        assert not objects['blob']
        assert CF not in json.dumps(project, ensure_ascii=False)
        assert not any(field in project['prefs'] for field in ONLINE)
    assert set(local['online']) == ONLINE and 'token' not in json.dumps(local).lower()
    return local


def verify(root):
    info = receipts(root)
    local = settings(root)
    selection = local['selection']
    cfg = local['online']
    assert cfg['check_host'] == CF and cfg['check_addr'] == '1.1.1.1'
    assert cfg['check_status'] == 200 and cfg['check_dns'] == 'static'
    assert not cfg['check_digest']
    assert set(info) == set(['configure_offline', 'recheck_offline', 'disabled_offline'][:len(info)])
    enabled(root, 'modified', 'Zatwierdź i włącz', False)
    enabled(root, 'rejected', 'Zatwierdź i włącz')
    enabled(root, 'enabled', 'Wyłącz kontrolę')
    if len(info) == 1:
        assert cfg['check_enabled'] and len(selection) == 1
        assert cfg['check_guid'] == selection[0]
        expected = 'v2 GET https://one.one.one.one/cdn-cgi/trace  1.1.1.1 ' + selection[0] + ' 200 static'
        assert cfg['check_approval'] == sha(expected.encode())
    else:
        folder = info['recheck_offline'][1]
        assert not cfg['check_enabled'] and not cfg['check_approval'] and not selection
        enabled(folder, 'cloud', 'Wyłącz kontrolę')
        enabled(folder, 'reapproved', 'Wyłącz kontrolę')
        enabled(folder, 'none', 'Rozpocznij audyt', False)
        assert not any(w['label'] == 'Wyłącz kontrolę' for w in controls(folder, 'invalidated'))
        if len(info) == 3:
            folder = info['disabled_offline'][1]
            enabled(folder, 'inactive', 'Rozpocznij audyt', False)
            assert not any(w['label'] == 'Wyłącz kontrolę' for w in controls(folder, 'inactive_cloud'))
    return dict(processes=len(info), exe=next(iter(info.values()))[0]['exe'],
                online_fields=len(cfg), check=cfg['check_enabled'],
                actions=sum(r['actions'] for r, _ in info.values()),
                screens=sum(len(r['screens']) for r, _ in info.values()))


if __name__ == '__main__':
    root = Path(sys.argv[1])
    out = verify(root)
    print(json.dumps(out))
    with (root / f"validated-settings-{out['processes']}.json").open('x') as output:
        json.dump(out, output, indent=2)

