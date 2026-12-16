"""Independent review of local virtual print output. Never export driver metadata."""
from pathlib import Path
from PIL import Image,ImageStat,ImageFilter,ImageChops
from pypdf import PdfReader
import pypdfium2 as pdfium
import sys,json

def compare(model,raster,grey):
    base=model.convert("RGB")
    picture=raster.convert("RGB")
    if (picture.width>picture.height)!=(base.width>base.height):
        picture=picture.transpose(Image.Transpose.ROTATE_90)
    w,h=picture.size
    scale=min(w/base.width,h/base.height)
    tw,th=round(scale*base.width),round(scale*base.height)
    x,y=(w-tw)//2,(h-th)//2
    picture=picture.crop((x,y,x+tw,y+th)).resize(base.size,Image.Resampling.LANCZOS)
    r,g,b=picture.split()
    if grey:
        assert max(ImageStat.Stat(ImageChops.difference(r,x)).mean[0] for x in (g,b))<0.7
    else:
        assert ImageStat.Stat(ImageChops.difference(r,b)).mean[0]>0.05
    src=base.convert("L")
    img=picture.convert("L")
    def ink(i):return 255-ImageStat.Stat(i).mean[0]
    ratio=ink(img)/ink(src)
    blur=ImageFilter.GaussianBlur(1.7)
    mae=ImageStat.Stat(ImageChops.difference(src.filter(blur),img.filter(blur))).mean[0]
    return round(mae,4),round(ratio,4)

def check(root):
    root=Path(root)
    for name in ("portrait","landscape","a3"):
        path=root/(name+".pdf")
        doc=PdfReader(path)
        assert len(doc.pages)==1
        assert doc.metadata["/Title"].startswith("DEMO-")
        pdf=pdfium.PdfDocument(path)
        ref=Image.open(path.with_suffix(".png"))
        rendered=pdf[0].render(scale=1.5).to_pil()
        mae,ratio=compare(ref,rendered,name!="portrait")
        print(json.dumps({"test":name,"mae":mae,"ink_ratio":ratio,"author_added_by_driver":bool(doc.metadata.get("/Author")),"producer_added_by_driver":bool(doc.metadata.get("/Producer"))}))
        assert mae<7 and .80<ratio<1.20
        rendered.save(root/("review-"+name+".png"))
if __name__=="__main__":check(sys.argv[1])
