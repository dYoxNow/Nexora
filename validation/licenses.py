"""Independent, offline verification of the shipped CycloneDX graph and texts.

Run against a temporary release tree and optionally a directory extracted by
Nexora.exe --verify-licenses --out <new>. No code or links in the BOM are run.
"""
from pathlib import Path
import argparse
import collections
import hashlib
import json
import re
import tomllib
import zlib
from zipfile import ZipFile

import jsonschema
from referencing import Registry, Resource

SCHEMAS = {
    'bom-1.6.schema.json': '3e92dddbc30cf7f6a02b80f0942b1a4cfd4fb1c26f1dfc4310afa9d613cafb93',
    'jsf-0.82.schema.json': '8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae',
    'spdx.schema.json': 'baa9d3bd1ed57b6751b0887edead6b5063ff53ff7429cf85d476c6c94af0166e',
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def validate_bom(bom, folder):
    registry = Registry()
    schemas = {}
    for name, digest in SCHEMAS.items():
        data = (folder / name).read_bytes()
        assert sha(data) == digest, (name, sha(data))
        schema = json.loads(data)
        registry = registry.with_resource(schema['$id'], Resource.from_contents(schema))
        schemas[name] = schema
    main = schemas['bom-1.6.schema.json']
    validator = jsonschema.validators.validator_for(main)(main, registry=registry)
    for problem in validator.iter_errors(bom):
        raise AssertionError((problem.json_path, problem.message[:420]))
    root = bom['metadata']['component']['bom-ref']
    refs = {c['bom-ref'] for c in bom['components']}
    assert len(refs) == len(bom['components']) and root not in refs
    refs.add(root)
    graph = {edge['ref']: edge['dependsOn'] for edge in bom['dependencies']}
    assert refs == graph.keys() and len(graph) == len(bom['dependencies'])
    assert all(len(v) == len(set(v)) for v in graph.values())
    seen, queue = set(), [root]
    while queue:
        node = queue.pop()
        if node not in seen:
            seen.add(node)
            queue.extend(graph[node])
    assert seen == refs, sorted(refs - seen)
    return sum(len(children) for children in graph.values())


def verify(directory, backend, schema_dir, exe_output=None, ui_zip=None, binary=None):
    if binary:
        image=binary.read_bytes()
        for resource in ("Lato-Regular.ttf","Lato-Bold.ttf","unifont-15.0.06.ttf.zlib","legal/"+backend+".zlib"):
            assert image.count(Path("assets",resource).read_bytes())==1,resource
        other="dx12" if backend=="glow" else "glow"
        assert Path("assets/legal",other+".zlib").read_bytes() not in image
    raw = zlib.decompress(Path('assets/legal', backend + '.zlib').read_bytes())
    data = json.loads(raw)
    assert data['backend'] == backend and data['version'] == 1
    lock = Path('Cargo.lock').read_text(encoding='utf-8')
    assert sha(lock.encode()) == data['lock']
    pinned = {(p['name'], p['version']): p.get('checksum') for p in tomllib.loads(lock)['package']}
    sbom = json.loads(data['sbom'])
    edges = validate_bom(sbom, schema_dir)
    meta = sbom['metadata']['component']
    assert meta['version'] == data['app'] == tomllib.loads(Path('Cargo.toml').read_text())['package']['version']
    assert backend == next(p['value'] for p in meta['properties'] if p['name'] == 'nexora:renderer')
    expected = {'SBOM.cdx.json': data['sbom'], 'THIRD_PARTY_NOTICES.txt': data['notices']}
    assert not re.search(r'(?i)file:///|[a-z]:(?:\\\\|\\Users\\)', data['notices'] + data['sbom'])
    referenced = set()
    roles = collections.Counter()
    names = set()
    for c, entry in zip(sbom['components'], data['components'], strict=True):
        name, version, mode = entry['name'], entry['version'], entry['mode']
        names.add(name)
        roles[mode] += 1
        assert (name, version) == (c['name'], c['version'])
        assert c['licenses'][0]['expression'] == entry['license']
        assert c['hashes'][0] == {'alg': 'SHA-256', 'content': entry['digest']}
        assert c['externalReferences'][0]['url'] == entry['source']
        assert re.fullmatch('[a-f0-9]{64}', entry['digest'])
        assert f'{name} {version}  [{mode}]  ' in data['notices']
        if mode in ('build', 'linked'):
            assert entry['digest'] == pinned[name, version]
            assert c['scope'] == ('excluded' if mode == 'build' else 'required')
        if mode == 'resource':
            datafile=Path('assets', entry['origin']).read_bytes()
            if name=='Unifont':
                assert entry['license']=='OFL-1.1' and entry['origin'].endswith('.ttf.zlib')
                datafile=zlib.decompress(datafile)
                assert len(datafile)==12452236
                assert sha(datafile)=='9282b6eff54eeca2e7f58c9a40a91049bd219f3e6a45fbee8eba013379b9af3a'
                assert 'Roman Czyborra' in data['texts'][entry['texts'][0]['sha']]
            assert sha(datafile) == entry['digest']
        assert entry['texts'] and any(len(data['texts'][t['sha']]) > 220 for t in entry['texts']), name
        for t in entry['texts']:
            digest = t['sha']
            text = data['texts'][digest]
            filename = f'LICENSES/{digest}.txt'
            assert sha(text.encode()) == digest and filename in data['notices']
            expected[filename] = text
            referenced.add(digest)
    assert set(data['texts']) == referenced
    assert {'MinGW-w64', 'SQLite', 'compiler-rt', 'Lato-Bold', 'Lato-Regular', 'Unifont', 'rust-std', 'ring'} <= names
    assert ('glow' in names) == (backend == 'glow')
    assert ('wgpu' in names) == (backend == 'dx12')
    for folder in filter(None, (directory, exe_output)):
        assert {file.name for file in (folder / 'LICENSES').iterdir()} == {h + '.txt' for h in referenced}
        for filename, text in expected.items():
            assert (folder / filename).read_bytes() == text.encode('utf-8'), filename
    if ui_zip:
        with ZipFile(ui_zip) as archive:
            assert len(archive.namelist()) == len(expected)
            assert set(archive.namelist()) == set(expected)
            for filename, text in expected.items():
                assert archive.read(filename) == text.encode('utf-8'), filename
    print(json.dumps(dict(renderer=backend, ui_zip=bool(ui_zip), schema='CycloneDX 1.6', components=len(data['components']),
                          roles=roles, dependencies=edges, texts=len(referenced), exe=bool(exe_output),
                          sha256=sha(data['sbom'].encode())), ensure_ascii=False))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    parser.add_argument('backend', choices=('glow', 'dx12'))
    parser.add_argument('--schema-dir', type=Path, default=Path('.tools/schemas'))
    parser.add_argument('--exe-output', type=Path)
    parser.add_argument('--ui-zip', type=Path)
    parser.add_argument('--binary',type=Path)
    args = parser.parse_args()
    verify(**vars(args))
