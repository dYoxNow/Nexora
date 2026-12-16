"""Independent PDF, XML and preview validation. Run only on synthetic datasets."""
import sys,json,subprocess,re,hashlib,collections,shutil
import xml.etree.ElementTree as ET
from pathlib import Path
from pypdf import PdfReader
from PIL import Image,ImageChops,ImageStat,ImageFilter
import pypdfium2 as pdfium
def compact(t):return re.sub(r'\s+','',t)
def review(folder):
    folder=Path(folder)
    data=json.loads((folder/'pages.json').read_text('utf8'))
    path=next(folder.glob('*.pdf'))
    pdf=PdfReader(path)
    renderer=pdfium.PdfDocument(path)
    assert len(renderer)==len(pdf.pages)==len(data)>0
    assert '/Metadata' not in pdf.trailer['/Root']
    assert not pdf.metadata or not any(pdf.metadata.get(k) for k in ('/Creator','/Producer'))
    assert not re.search(rb'(?:Nexora|printpdf|[A-Z]:[\\/](?:Users|Windows))',path.read_bytes(),flags=re.I)
    table=[]
    for n,(model,page) in enumerate(zip(data,pdf.pages),start=1):
        content=page.extract_text()
        expected=[op['Text']['s'] for op in model['ops'] if 'Text' in op]
        assert content.strip() and expected,(n,"empty")
        assert '/Annots' not in page
        assert not re.search(r'(?:Nexora|printpdf|[A-Z]:[\\/](?:Users|Windows))',content,flags=re.I)
        assert not any('\ufffd' in s for s in expected)
        assert abs(float(page.mediabox.width)-model['width'])<.01 and abs(float(page.mediabox.height)-model['height'])<.01
        for font in page['/Resources']['/Font'].values():
            f=font.get_object()
            assert '/ToUnicode' in f
            assert '/FontFile2' in f['/DescendantFonts'][0].get_object()['/FontDescriptor']
        src=compact(''.join(expected));dst=compact(content)
        missing=collections.Counter(src)-collections.Counter(dst)
        assert not missing,(n,missing)
        reference=renderer[n-1].render(scale=1.5).to_pil().convert("RGB")
        reference.save(folder/f'pdf-{n:03}.png')
        preview=Image.open(folder/f'view-{n:03}.png').convert('RGB')
        assert preview.size==reference.size,(preview.size,reference.size)
        diff=ImageChops.difference(preview.filter(ImageFilter.GaussianBlur(1)),reference.filter(ImageFilter.GaussianBlur(1)))
        mae=sum(ImageStat.Stat(diff).mean)/3
        assert mae<5.,(n,mae)
        thumb=reference.copy();thumb.thumbnail((850,830))
        thumb.save(folder/f'review-{n:03}.png')
        table.append(dict(page=n,text_characters=len(content),missing_characters=sum(missing.values()),mae=round(mae,4),px=reference.size))
    for ext in ['svg','graphml','drawio']:
        for doc in folder.glob('*.'+ext):
            root=ET.parse(doc).getroot()
            assert not any('script' in e.tag.lower() for e in root.iter())
            if ext=='drawio':
                nodes={n.attrib['id'] for n in root.findall('.//mxCell') if n.get('vertex')=='1'}
                assert all(n.get(k) in nodes for n in root.findall('.//mxCell') if n.get('edge')=='1' for k in ('source','target'))
    if shutil.which('pdftoppm'):
        subprocess.run(['pdftoppm','-png','-scale-to','720',str(path),str(folder/'poppler')],check=True)
    summary=dict(sha256=hashlib.sha256(path.read_bytes()).hexdigest(),pages=table)
    (folder/'comparison.json').write_text(json.dumps(summary,indent=2),encoding='utf8')
    print(path.name,len(data),'pages',max(x['mae'] for x in table),'max MAE')
if __name__=="__main__":
    for directory in sys.argv[1:]:review(directory)

