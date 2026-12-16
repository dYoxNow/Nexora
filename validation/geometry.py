"""Independent straight-line layout diagnostics on small GraphML comparisons.
The metric only counts proper interior crossings between non-incident segments.
"""
from pathlib import Path
import math, json, statistics, sys
import xml.etree.ElementTree as ET

def cross(a,b,p):
    return (b[0]-a[0])*(p[1]-a[1])-(b[1]-a[1])*(p[0]-a[0])

def geometry(path):
    root=ET.parse(path).getroot()
    points={}
    for node in root.findall(".//{*}node"):
        data={e.attrib["key"]:e.text for e in node}
        points[node.attrib["id"]]=(float(data["x"]),float(data["y"]))
    bars=[(points[e.attrib["source"]],points[e.attrib["target"]]) for e in root.findall(".//{*}edge")]
    assert len(bars)<=2000 and 1<len(points)<=2000
    assert len(points)==len(set(points.values()))
    cuts=0
    for i,(a,b) in enumerate(bars):
        for c,d in bars[:i]:
            if a==c or b==c or a==d or b==d:
                continue
            if cross(a,b,c)*cross(a,b,d)<0 and cross(c,d,a)*cross(c,d,b)<0:
                cuts+=1
    overlaps=0
    pts=list(points.values())
    for i,(x,y) in enumerate(pts):
        overlaps+=sum(abs(px-x)<180 and abs(py-y)<72 for px,py in pts[:i])
    w,h=(max(row)-min(row)+pad for row,pad in zip(zip(*pts),(180,72)))
    lengths=[math.dist(a,b) for a,b in bars]
    return {"nodes":len(points),"edges":len(bars),"proper_crossings":cuts,"overlaps":overlaps,"mean_edge":round(statistics.mean(lengths),2),
            "canvas":[round(w),round(h)],"card_area":round(len(points)*180*72/(w*h),3)}

if __name__=="__main__":
    for raw in sys.argv[1:]:
        print(json.dumps({Path(raw).parent.name:geometry(Path(raw))}))

