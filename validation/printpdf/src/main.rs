//! Independent typesetting trial. Run from repository root.
use printpdf::*;
fn text(ops:&mut Vec<Op>,id:&FontId,x:f32,y:f32,s:&str){
    ops.extend([Op::StartTextSection,Op::SetTextCursor{pos:Point{x:Pt(x),y:Pt(y)}},Op::SetFont{font:PdfFontHandle::External(id.clone()),size:Pt(11.)},Op::ShowText{items:vec![TextItem::Text(s.to_owned())]},Op::EndTextSection]);
}
fn line(ops:&mut Vec<Op>,a:(f32,f32),b:(f32,f32)){
    ops.push(Op::DrawLine{line:Line{points:[a,b].into_iter().map(|(x,y)|LinePoint{p:Point{x:Pt(x),y:Pt(y)},bezier:false}).collect(),is_closed:false}});
}
fn main(){
    let mut warnings=Vec::new();
    let font=ParsedFont::from_bytes(include_bytes!("../../../assets/Lato-Regular.ttf"),0,&mut warnings).unwrap();
    let mut doc=PdfDocument::new("Kontrola łamania tekstu");
    let id=doc.add_font(&font);
    let mut pages=Vec::new();
    for (n,rows) in (1..=90).collect::<Vec<_>>().chunks(35).enumerate(){
        let mut ops=vec![];
        text(&mut ops,&id,36.,800.,&format!("Tabela • ąćęłńóśźż ĄĆĘŁŃÓŚŹŻ • strona {}",n+1));
        for (i,k) in rows.iter().enumerate(){
            let y=770.-i as f32*18.;
            text(&mut ops,&id,36.,y,&k.to_string());text(&mut ops,&id,140.,y,"Łącze • Łódź • żółć");
            line(&mut ops,(36.,y-4.),(560.,y-4.));
        }
        for (i,name) in ["A","B","C"].iter().enumerate(){text(&mut ops,&id,90.+i as f32*150.,70.,name)}
        line(&mut ops,(110.,75.),(220.,75.));line(&mut ops,(260.,75.),(370.,75.));
        pages.push(PdfPage::new(Mm(210.),Mm(297.),ops));
    }
    let mut warnings=Vec::new();let bytes=doc.with_pages(pages).save(&PdfSaveOptions::default(),&mut warnings);
    println!("bytes={} warnings={}",bytes.len(),warnings.len());
    std::fs::write(".work/printpdf.pdf",bytes).unwrap();
}
