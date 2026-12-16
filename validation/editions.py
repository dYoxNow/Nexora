"""Verify extractable data. Run only on project-owned synthetic outputs."""
import csv, json, re, sys, hashlib
from html.parser import HTMLParser
from pathlib import Path
from zipfile import ZipFile
from pypdf import PdfReader
from openpyxl import load_workbook
import pypdfium2 as pdfium

SENTINEL = '10.38.217.91'
FORBID = re.compile(r'do-not-disclose|Nexora|[A-Z]:[\\/](?:Users|Windows)|printpdf|<script\b',re.I)
def compact(s): return re.sub(r'\s+','',s)
def neutral(s):
    if s.startswith(("'",'\r','\n','\t')) or s.lstrip().startswith(tuple('=+-@＝＋－＠')): return "'"+s
    return s
class HTML(HTMLParser):
    def __init__(self):
        super().__init__()
        self.values=[]
        self.cell=False
    def handle_starttag(self,tag,attrs):
        assert tag not in ('script','iframe','object','embed','a','link','form')
        assert not any(key.startswith('on') or (key in ('src','href') and not value.startswith('data:')) for key,value in attrs)
        if tag=='td':
            self.values.append('')
            self.cell=True
    def handle_endtag(self,tag):
        if tag=='td': self.cell=False
    def handle_data(self,data):
        if self.cell:self.values[-1]+=data

def review(path):
    def safe(s):
        assert not FORBID.search(s),(path.name,FORBID.search(s))
        if path.name in ('INV','KSC'):assert SENTINEL not in s,path.name
    js=(path/'document.json').read_text('utf8')
    safe(js)
    d=json.loads(js)
    values=[v for s in d['sections'] for r in s['rows'] for v in r]
    html=(path/'document.html').read_text('utf8')
    safe(html)
    parser=HTML()
    parser.feed(html)
    assert parser.values==values,(path.name,'HTML',len(values),len(parser.values))
    safe((path/'document.csv').read_text('utf-8-sig'))
    with (path/'document.csv').open('r',encoding='utf-8-sig',newline='') as f:
        csv_rows=list(csv.DictReader(f,delimiter=';'))
    expected=[(s['title'],str(i+1),k,neutral(v)) for s in d['sections'] for i,row in enumerate(s['rows']) for k,v in zip(s['heads'],row)]
    data=[tuple(r[x] for x in ('Sekcja','Wiersz','Pole','Wartość')) for r in csv_rows if r['Wiersz']!='0']
    assert expected==data,(path.name,'CSV',len(data))
    with ZipFile(path/'document.xlsx') as z:
        for i in z.namelist():
            assert 'externalLinks' not in i
            if i.endswith('.xml'):safe(z.read(i).decode('utf8'))
    wb=load_workbook(path/'document.xlsx',read_only=True)
    sections=[s for s in d['sections'] if s['rows']]
    assert len(wb.worksheets)==1+len(sections)
    for ws,s in zip(wb.worksheets[1:],sections):
        read=[]
        for row in ws.iter_rows(min_row=5,min_col=2,max_col=1+len(s['heads'])):
            assert not any(c.data_type=='f' for c in row)
            read.append([c.value or '' for c in row])
        assert read==[s['heads']]+s['rows'],(path.name,s['title'],'XLSX')
    wb.close()
    model=json.loads((path/'pages.json').read_text('utf8'))
    pdf=PdfReader(path/'document.pdf')
    renderer=pdfium.PdfDocument(path/'document.pdf')
    assert not pdf.metadata or not any(pdf.metadata.get(k) for k in ('/Creator','/Producer'))
    assert '/Metadata' not in pdf.trailer['/Root']
    assert len(pdf.pages)==len(model)==len(renderer)>0
    for n,(page,layout) in enumerate(zip(pdf.pages,model)):
        text=page.extract_text()
        safe(text)
        pred=compact(''.join(op['Text']['s'] for op in layout['ops'] if 'Text' in op))
        assert compact(text)==pred,(path.name,n,'glyph order',len(compact(text)),len(pred))
        assert '/Annots' not in page
        if '--images' in sys.argv:
            pic=renderer[n].render(scale=1.5).to_pil().convert('RGB')
            pic.save(path/f'pdf-{n+1:03}.png')
    doc_hash=hashlib.sha256((path/'document.pdf').read_bytes()).hexdigest()
    assert any(r['Wartość']==doc_hash for r in csv_rows)
    print(path.name,len(model),'pages',len(sections),'tables',len(values),'values')
    return dict(code=path.name,pages=len(model),tables=len(sections),values=len(values),pdf=doc_hash)
if __name__=='__main__':
    root=Path(sys.argv[1])
    summary=[review(d) for d in sorted(root.iterdir()) if (d/'document.json').is_file()]
    assert len(summary)==18
    print('PASS',len(summary),sum(x['pages'] for x in summary),sum(x['values'] for x in summary))
    (root/'audit.json').write_text(json.dumps(summary,indent=2),encoding='utf8')

