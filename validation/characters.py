"""Verify the font resources in a real EXE export, including a mixed-script name."""
from pathlib import Path
import json, sys, hashlib
from pypdf import PdfReader
from documents import review
def validate(root,unicode_expected):
    report=next(root.glob("*.pdf"))
    reader=PdfReader(report,strict=True)
    found={}
    content=""
    extra=set()
    for i,page in enumerate(reader.pages):
        content+=page.extract_text()
        for font in page["/Resources"]["/Font"].values():
            f=font.get_object()
            name=f["/BaseFont"]
            if name=="/UnifontMedium":extra.add(i)
            descriptor=f["/DescendantFonts"][0].get_object()["/FontDescriptor"]
            digest=hashlib.sha256(descriptor["/FontFile2"].get_data()).hexdigest()
            assert found.setdefault(name,digest)==digest
    assert found["/Lato-Bold"]=="8a0aace75d33794eece4b28187bfc1df0bbd2888b5d8a56e01788c8d65d16be1"
    assert found["/Lato-Regular"]=="d636e4683231f931eda222d588e944d082bfd3bdba02f928bee461c0f185b251"
    assert bool(extra)==unicode_expected
    if unicode_expected:
        assert found["/UnifontMedium"]=="9282b6eff54eeca2e7f58c9a40a91049bd219f3e6a45fbee8eba013379b9af3a"
        assert "Łódź 例 東京" in " ".join(content.split()),content[:120]
        for suffix in ("svg","graphml","drawio"):
            assert "Łódź 例 東京" in next(root.glob("*."+suffix)).read_text("utf8")
        data=json.loads((root/"pages.json").read_bytes())
        assert extra=={i for i,p in enumerate(data) if any(o.get("Text",{}).get("fallback") for o in p["ops"])}
    review(root)
    return dict(pages=len(reader.pages),typefaces=len(found),extra_pages=sorted(p+1 for p in extra),length=report.stat().st_size)
if __name__=="__main__":
    for n,d in enumerate(sys.argv[1:]):
        print(validate(Path(d),not n))
