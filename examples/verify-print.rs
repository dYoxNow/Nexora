//! Explicit DEMO-only integration test against the local Windows PDF driver.
use anyhow::{Context, Result, ensure};
use nexora::{
    demo,
    reports::{
        Kind, Paper,
        archive::{OpenReport, Options},
    },
    system::printing::{self, Request, Target},
};
use std::{fs, path::Path};
fn main() -> Result<()> {
    let base = std::env::args_os()
        .nth(1)
        .context("Wskaż nowy folder w .work.")?;
    let root = std::path::absolute(Path::new(&base))?;
    let parent = root.parent().context("Brak folderu.")?;
    ensure!(
        parent.canonicalize()? == Path::new(".work").canonicalize()?,
        "Test wymaga nowego podkatalogu .work."
    );
    fs::create_dir(&root)?;
    let p = demo::pv()?;
    for (name, kind, paper, grey) in [
        ("portrait", Kind::Summary, Paper::Portrait, false),
        ("landscape", Kind::Wan, Paper::Landscape, true),
        ("a3", Kind::Map, Paper::A3, true),
    ] {
        let r = OpenReport::create(
            &p,
            p.latest().unwrap(),
            kind,
            &Options {
                paper: Some(paper),
                ..Default::default()
            },
        )?;
        let i = if kind == Kind::Map {
            r.edition
                .pages
                .iter()
                .position(|page| {
                    page.width > 1000.
                        && page.heading.starts_with("Mapa")
                        && page
                            .ops
                            .iter()
                            .filter(|o| matches!(o, nexora::reports::Op::Line { .. }))
                            .count()
                            > 35
                })
                .context("Brak A3.")?
        } else {
            usize::from(kind == Kind::Wan)
        };
        let page = &r.edition.pages[i];
        let filename = root.join(format!("{name}.pdf"));
        let target = Target::TrainingPdf(filename.clone());
        let Some(receipt) = printing::deliver(
            &r.edition,
            Request {
                first: i + 1,
                last: i + 1,
                target,
                grey,
            },
            |_, _| Ok(()),
        )?
        else {
            anyhow::bail!("Nie wysłano strony.")
        };
        ensure!(
            receipt.first == i + 1 && receipt.last == i + 1,
            "Niewłaściwe strony."
        );
        r.edition
            .render(i, 1.5)?
            .save(root.join(format!("{name}.png")))?;
        println!(
            "{name} / {} x {} / {} / job {}",
            page.width,
            page.height,
            i + 1,
            receipt.job
        );
    }
    Ok(())
}
