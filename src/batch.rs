//! Explicit, offline batch entry points. Output files are never sent anywhere.
use crate::storage::{self, Key, Purpose, settings::LocalProfile};
use crate::{
    audit::{self, Control, Scope},
    domain::*,
    reports::{self, Kind},
    sources, system,
    topology::{self, Layout, View},
};
use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::Instant,
};

mod controls;
mod performance;
mod scope;
fn local_selection(mut cards: Vec<Adapter>, scope: &str) -> Result<Vec<Adapter>> {
    let selected = match scope {
        "all" => cards,
        "active" => cards.into_iter().filter(Adapter::active).collect(),
        "vpn" => cards.into_iter().filter(Adapter::vpn_active).collect(),
        "ethernet" => cards
            .into_iter()
            .filter(Adapter::active_ethernet)
            .take(1)
            .collect(),
        "two" => {
            cards.retain(Adapter::active);
            cards.sort_by_key(|a| {
                (
                    !a.active_ethernet(),
                    a.ips.is_empty(),
                    a.if_type == 24,
                    !a.physical,
                    a.index,
                )
            });
            ensure!(
                cards.len() >= 2,
                "Do próby dwóch kart potrzebne są dwa aktywne interfejsy."
            );
            cards.truncate(2);
            cards
        }
        "" => bail!("Podaj --scope all, active, two, ethernet, vpn lub GUID."),
        _ => {
            let mut ids = std::collections::BTreeSet::new();
            for name in split(scope) {
                let id = name
                    .strip_prefix('{')
                    .and_then(|v| v.strip_suffix('}'))
                    .unwrap_or(name);
                ensure!(
                    !id.is_empty() && ids.insert(id.to_ascii_lowercase()),
                    "Powtórzony lub pusty GUID interfejsu."
                );
            }
            cards.retain(|a| ids.contains(&a.guid.to_ascii_lowercase()));
            ensure!(
                cards.len() == ids.len(),
                "Nie odczytano wszystkich wskazanych interfejsów. Sprawdź wybór."
            );
            cards
        }
    };
    ensure!(
        !selected.is_empty(),
        "Nie znaleziono interfejsów odpowiadających wybranemu zakresowi."
    );
    let mut seen = std::collections::BTreeSet::new();
    ensure!(
        selected
            .iter()
            .all(|c| !c.guid.is_empty() && seen.insert(c.guid.to_ascii_lowercase())),
        "Niejednoznaczny identyfikator karty Windows."
    );
    Ok(selected)
}
fn param<'a>(args: &'a [OsString], key: &str) -> Option<&'a OsString> {
    args.windows(2).find(|v| v[0] == key).map(|v| &v[1])
}
fn val(args: &[OsString], key: &str) -> String {
    param(args, key)
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default()
}
pub fn write_new(path: &Path, bytes: impl AsRef<[u8]>) -> Result<()> {
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .context("Nie można utworzyć pliku. Sprawdź folder i konflikt nazwy.")?;
    f.write_all(bytes.as_ref())?;
    f.sync_all()?;
    Ok(())
}
#[derive(Serialize)]
struct Export<'a> {
    version: &'a str,
    project: &'a str,
    id: Id,
    register: &'a Register,
    local: &'a Local,
    topology: &'a topology::Topology,
    positions: &'a IdMap<[f32; 2]>,
    duration_ms: u128,
    peak_working_set: u64,
    census: BTreeMap<&'a str, usize>,
}
fn dump(p: &Project, out: &Path, local: bool, timer: Instant) -> Result<()> {
    let s = p.latest().context("Brak migawki")?;
    let l = &s.local;
    let g = topology::derive(p.id, &s.register, l, s.cutoff).projection(View::Overview, "");
    let pos = topology::positions(&g, Layout::Layered, &s.map.pins);
    let stored = p
        .reports
        .iter()
        .find(|r| r.kind == Kind::Technical.code() && r.snapshot == s.id)
        .map(|r| reports::archive::OpenReport::read(p, r.id))
        .transpose()?;
    let publication = if let Some(r) = stored {
        r
    } else {
        reports::archive::OpenReport::create(p, s, Kind::Technical, &Default::default())?
    };
    let doc = publication.document();
    let pages = &publication.edition.pages;
    let pdf = &*publication.pdf;
    let (main, map) = if local {
        ("LocalAudit", "LocalTopology")
    } else {
        ("DEMO-TECH", "DEMO-MAP")
    };
    write_new(&out.join(format!("{main}.pdf")), pdf)?;
    write_new(&out.join(format!("{map}.svg")), reports::svg(&g, &pos))?;
    if !local {
        write_new(
            &out.join(format!("{map}.graphml")),
            reports::graphml(&g, &pos),
        )?;
        write_new(
            &out.join(format!("{map}.drawio")),
            reports::drawio(&g, &pos),
        )?;
        write_new(
            &out.join(format!("{map}.png")),
            reports::vector::png(&g, &pos)?,
        )?;
        write_new(&out.join(format!("{main}.html")), doc.html())?;
        write_new(&out.join("pages.json"), serde_json::to_vec(&pages)?)?;
        for (i, page) in pages.iter().enumerate() {
            reports::vector::raster(page, 1.5, None)?
                .save(out.join(format!("view-{:03}.png", i + 1)))?;
        }
    }
    let report = Export {
        version: env!("CARGO_PKG_VERSION"),
        project: &p.name,
        id: p.id,
        register: &s.register,
        local: l,
        topology: &g,
        positions: &pos,
        duration_ms: timer.elapsed().as_millis(),
        peak_working_set: system::peak_working_set(),
        census: BTreeMap::from([
            ("assets", s.register.assets.len()),
            ("adapters", l.cards.len()),
            ("neighbors", l.neighbors.len()),
            ("routes", l.routes.len()),
            ("sockets", l.sockets.len()),
            ("wildcard", l.review.len()),
            ("edges", g.links.len()),
            ("pages", pages.len()),
        ]),
    };
    write_new(
        &out.join(format!("{main}.json")),
        serde_json::to_vec_pretty(&report)?,
    )?;
    Ok(())
}
pub fn run(args: &[OsString]) -> Result<()> {
    let timer = Instant::now();
    if args.iter().any(|a| a == "--version") {
        println!("{}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let path = PathBuf::from(param(args, "--out").context("Wskaż nowy folder przez --out.")?);
    ensure!(
        !path.as_os_str().is_empty() && !system::is_remote(&path),
        "Wymagany jest folder lokalny."
    );
    if path.exists() {
        ensure!(
            path.is_dir() && fs::read_dir(&path)?.next().is_none(),
            "Wybierz pusty folder wyników."
        )
    } else {
        fs::create_dir_all(&path)?
    }
    if args
        .first()
        .is_some_and(|s| s == "--verify-storage" || s == "--verify-recovery")
    {
        ensure!(
            args.len() == 4 && args[2] == "--out",
            "--verify-storage <case> --out <new folder>"
        );
        let r = if args[0] == "--verify-storage" {
            storage::trial::run(args[1].to_str().unwrap_or_default(), &path)
        } else {
            storage::trial::verify_recovery(Path::new(&args[1]), &path)
        };
        if let Err(e) = &r {
            let _ = write_new(&path.join("error.txt"), format!("{e:#}"));
        }
        return r;
    }
    if args
        .first()
        .is_some_and(|s| s == "--verify-performance" || s == "--verify-report-size")
    {
        ensure!(
            args.len() == 4 && args[2] == "--out",
            "--verify-performance | --verify-report-size <0 .. 10000> --out <new folder>"
        );
        let count = args[1]
            .to_str()
            .context("Liczba urządzeń")?
            .parse::<usize>()?;
        let result = if args[0] == "--verify-performance" {
            performance::measure(count, &path)
        } else {
            performance::report_size(count, &path)
        };
        if let Err(e) = &result {
            let _ = write_new(&path.join("error.txt"), format!("{e:#}"));
        }
        return result;
    }
    if args.first().is_some_and(|s| s == "--verify-scope") {
        ensure!(
            args.len() == 4 && args[2] == "--out",
            "--verify-scope <DEMO.json> --out <new folder>"
        );
        let result = scope::verify(Path::new(&args[1]), &path);
        if result.is_err() {
            let _ = write_new(&path.join("error.txt"), "Błąd kontroli zakresu kart DEMO.");
        }
        return result;
    }
    if args.first().is_some_and(|s| s == "--verify-tls") {
        ensure!(
            args.len() == 3 && args[1] == "--out",
            "--verify-tls --out <new folder>"
        );
        let result = system::online::trial::run()?;
        return write_new(
            &path.join("result.json"),
            serde_json::to_vec_pretty(&result)?,
        );
    }
    if args.first().is_some_and(|s| s == "--verify-controls") {
        ensure!(
            args.len() == 4 && args[2] == "--out",
            "--verify-controls <folder DEMO> --out <new folder>"
        );
        let run = controls::verify(Path::new(&args[1]), &path);
        if let Err(e) = &run {
            let _ = write_new(&path.join("error.txt"), format!("{e:#}"));
        }
        return run;
    }
    if args.first().is_some_and(|s| s == "--verify-file-id") {
        ensure!(
            args.len() == 4 && args[2] == "--out",
            "--verify-file-id <file> --out <new folder>"
        );
        let input = std::path::absolute(Path::new(&args[1]))?;
        ensure!(!system::is_remote(&input), "Wymagany plik lokalny.");
        let chosen = system::detect_candidate(&input, false);
        let installed = system::detect_candidate(&input, true);
        return write_new(
            &path.join("metadata.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "selected":chosen,"with_registration":installed
            }))?,
        );
    }
    if args.first().is_some_and(|s| s == "--verify-topology") {
        ensure!(
            args.len() == 4 && args[2] == "--out",
            "--verify-topology <DEMO.nexora> --out <new folder>"
        );
        let input = std::path::absolute(Path::new(&args[1]))?;
        ensure!(
            !system::is_remote(&input),
            "Wymagany jest lokalny projekt DEMO."
        );
        let opened = storage::load(&input, "")?.project;
        ensure!(
            opened.demo && !opened.snapshots.is_empty(),
            "Wymagane migawki DEMO."
        );
        for snapshot in &opened.snapshots {
            let graph = audit::changes::graph(snapshot, opened.id);
            ensure!(graph.clean(), "Niepełny graf.");
            let data =
                serde_json::json!({"case":snapshot.site,"graph":graph,"cutoff":snapshot.cutoff});
            write_new(
                &path.join(format!("snapshot-{}.json", snapshot.id)),
                serde_json::to_vec(&data)?,
            )?;
        }
        return Ok(());
    }
    if args.first().is_some_and(|s| s == "--verify-runtime") {
        ensure!(
            args.len() == 3 && args[1] == "--out",
            "--verify-runtime --out <new folder>"
        );
        return runtime_check(&path);
    }
    if args.first().is_some_and(|s| s == "--verify-licenses") {
        ensure!(
            args.len() == 3 && args[1] == "--out",
            "--verify-licenses --out <new folder>"
        );
        return crate::notices::Notices::read()?.write_to(&path);
    }
    let local = args.iter().any(|a| a == "--local-audit");
    let templates = args.iter().any(|s| s == "--verify-templates");
    if templates || args.iter().any(|s| s == "--demo") {
        ensure!(
            !local && param(args, "--xml").is_none(),
            "Wybierz jeden typ wejścia."
        );
        return demo_files(&path, templates);
    }
    let mut p = if local {
        Project::new("Test lokalny", "Stanowisko testowe", "Operator")
    } else {
        Project::new("DEMO", "Obiekt testowy DEMO", "Zespół testów")
    };
    p.demo = !local;
    if local {
        ensure!(
            !args.iter().any(|a| a == "--xml"),
            "Test lokalny jest oddzielony od importu."
        );
        let (cards, _) = system::cards()?;
        let scope = val(args, "--scope");
        let selected = local_selection(cards, &scope)?;
        let duration = param(args, "--seconds")
            .map(|v| v.to_string_lossy().parse::<u32>())
            .transpose()?
            .unwrap_or(60);
        ensure!(
            (1..=3600).contains(&duration),
            "Wybierz czas od 1 do 3600 sekund."
        );
        if let Some(file) = param(args, "--repeat-from") {
            let prev = Path::new(file);
            ensure!(
                !system::is_remote(prev),
                "Użyj lokalnej kopii poprzedniego pomiaru."
            );
            let existing = storage::load(prev, "")?.project;
            ensure!(
                existing.name == "Test lokalny"
                    && !existing.demo
                    && existing.data.assets.is_empty()
                    && existing.data.sources.is_empty()
                    && existing.data.files.is_empty()
                    && existing
                        .data
                        .records
                        .values()
                        .all(|r| crate::catalog::computed(&r.section)),
                "Niewłaściwy projekt pomiaru lokalnego."
            );
            p = existing;
        }
        let count = p.snapshots.len();
        let db_path = path.join("Test lokalny.nexora");
        let prefs = LocalProfile {
            profile: Profile::Custom,
            custom_reports: vec!["TECH".into(), "SUM".into()],
            ..Default::default()
        };
        let mut frozen = Scope::passive(selected, duration);
        frozen.profile = prefs.profile;
        let mut rev = None;
        let result = audit::run::execute(
            &mut p,
            &frozen,
            &prefs,
            &Control::default(),
            |_| {},
            |project| {
                let v = storage::save(&db_path, project, &Key::default(), rev, Purpose::Project)?;
                rev = Some(v.revision);
                Ok(())
            },
        )?;
        ensure!(
            result.completed && result.failed == 0 && p.snapshots.len() == count + 1,
            "Nie zakończono wszystkich etapów lokalnych."
        );
        let opened = storage::load(&db_path, "")?.project;
        let a = p.latest().context("Brak migawki pomiarowej.")?;
        let b = opened.latest().context("Nie odtworzono migawki.")?;
        let ga = audit::changes::graph(a, p.id).projection(View::Overview, "");
        let gb = audit::changes::graph(b, opened.id).projection(View::Overview, "");
        let aligned = topology::positions(&ga, Layout::Layered, &a.map.pins)
            == topology::positions(&gb, Layout::Layered, &b.map.pins);
        ensure!(
            p.data == opened.data && ga == gb && aligned && p.reports == opened.reports,
            "Wynik lub układ zmienił się po odczycie."
        );
        for r in &opened.reports {
            reports::archive::OpenReport::read(&opened, r.id)?;
        }
        let keys = gb.links.iter().map(|l| l.id).collect::<Ids>();
        let duplicates = gb.links.len() - keys.len();
        let previous = opened
            .snapshots
            .iter()
            .rev()
            .nth(1)
            .map(|s| audit::changes::graph(s, opened.id).projection(View::Overview, ""));
        let common = previous
            .as_ref()
            .map(|g| g.nodes.keys().filter(|k| gb.nodes.contains_key(*k)).count());
        let delta = serde_json::json!({"snapshot_count":opened.snapshots.len(),"reports_verified":opened.reports.len(),"windows":b.local.cards.len(),"matching_topology_on_reopen":true,"matching_layout_on_reopen":aligned,"shared_node_ids_vs_prior":common,"duplicate_link_ids":duplicates,"assets":opened.data.assets.len(),"input_sources":opened.data.sources.len(),"durable":true});
        write_new(
            &path.join("Reopen.json"),
            serde_json::to_vec_pretty(&delta)?,
        )?;
        p = opened;
    } else if let Some(file) = param(args, "--xml") {
        let path = Path::new(file);
        let source = sources::xml::nmap(
            p.id,
            "DEMO",
            path.file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .as_ref(),
            &sources::bounded_read(path, sources::MAX_FILE)?,
        )?;
        p.reg().attach_xml(source);
        audit::run::analyze(&mut p, Local::default(), Profile::Quick, now(), &[])?;
    } else {
        bail!("Nieznany tryb pracy.")
    };

    dump(&p, &path, local, timer)?;
    if local {
        write_new(
            &path.join("Process.json"),
            serde_json::to_vec_pretty(&system::process_stats()?)?,
        )?;
    }
    Ok(())
}

fn demo_files(path: &Path, templates: bool) -> Result<()> {
    use reports::archive::{self, OpenReport};
    use sources::tables;
    let mut p = crate::demo::pv()?;
    let file = path.join("DEMO-PV-05.nexora");
    let last = p.latest().context("Brak migawki demonstracyjnej.")?.id;
    if templates {
        for k in Kind::ALL {
            if !p
                .reports
                .iter()
                .any(|r| r.kind == k.code() && r.snapshot == last)
            {
                archive::create(&mut p, last, k, &Default::default())?;
            }
        }
    }
    storage::save(&file, &p, &Key::default(), None, Purpose::Project)?;
    let q = storage::load(&file, "")?.project;
    ensure!(
        p.data == q.data
            && p.snapshots == q.snapshots
            && p.reports == q.reports
            && p.blobs == q.blobs,
        "Niezgodne dane projektu szkoleniowego po ponownym otwarciu."
    );
    drop(p);
    let linked = tables::linked(&q);
    let xlsx = tables::xlsx(
        &linked,
        "DEMO  •  Dolina    /    Rejestr i dokumentacja",
        &q.author,
        true,
    )?;
    write_new(&path.join("DEMO-Rejestr.xlsx"), xlsx)?;
    if templates {
        write_new(&path.join("tables.json"), serde_json::to_vec(&linked)?)?;
    }
    for meta in &q.reports {
        let r = OpenReport::read(&q, meta.id)?;
        if templates {
            export_training_edition(&r, path, 1.5)?;
        } else {
            write_new(&path.join(format!("DEMO-{}.pdf", meta.kind)), &*r.pdf)?;
        }
    }
    Ok(())
}
fn export_training_edition(
    r: &reports::archive::OpenReport,
    path: &Path,
    scale: f32,
) -> Result<()> {
    let sub = path.join(r.document().kind.code());
    fs::create_dir(&sub)?;
    write_new(&sub.join("document.pdf"), &*r.pdf)?;
    write_new(&sub.join("document.json"), r.json()?)?;
    write_new(&sub.join("document.html"), r.document().html())?;
    write_new(&sub.join("document.csv"), r.csv(sources::tables::EXCEL)?)?;
    write_new(&sub.join("document.xlsx"), r.xlsx()?)?;
    write_new(
        &sub.join("pages.json"),
        serde_json::to_vec(&r.edition.pages)?,
    )?;
    for i in 0..r.edition.pages.len() {
        r.edition
            .render(i, scale)?
            .save(sub.join(format!("view-{:03}.png", i + 1)))?;
    }
    Ok(())
}

/// Exercise Rust unwinding and TLS on the exact packaged Windows executable.
/// No messages or project contents enter the panic hook. This mode is never
/// run in a session or a packet observer process.
fn runtime_check(path: &Path) -> Result<()> {
    use std::{
        panic,
        sync::atomic::{AtomicUsize, Ordering},
        thread,
    };
    static DROPPED: AtomicUsize = AtomicUsize::new(0);
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            DROPPED.fetch_add(1, Ordering::SeqCst);
        }
    }
    thread_local! {static TLS:Guard=const{Guard};}
    const N: usize = 50;
    let previous = panic::take_hook();
    panic::set_hook(Box::new(|_| {}));
    let exercise = || -> Result<()> {
        for _ in 0..N {
            let result = thread::Builder::new().name("Runtime".into()).spawn(|| {
                TLS.with(|_| {});
                panic::catch_unwind(|| {
                    let _stack = Guard;
                    panic!("Expected unwind in isolated portable self-test");
                })
                .is_err()
            })?;
            ensure!(matches!(result.join(), Ok(true)), "Unwind check failed");
        }
        Ok(())
    };
    let status = exercise();
    panic::set_hook(previous);
    status?;
    for _ in 0..250 {
        if DROPPED.load(Ordering::SeqCst) == 2 * N {
            break;
        }
        thread::sleep(std::time::Duration::from_millis(1))
    }
    let count = DROPPED.load(Ordering::SeqCst);
    ensure!(count == 2 * N, "TLS or stack destructor failed");
    let body = serde_json::json!({"version":env!("CARGO_PKG_VERSION"),"threads":N,"caught":N,"destructors":count,"sqlite":rusqlite::version()});
    write_new(
        &path.join("runtime.json"),
        serde_json::to_vec_pretty(&body)?,
    )
}

#[cfg(test)]
mod scope_tests {
    use super::*;
    #[test]
    fn exact_interfaces_before_passive_test() {
        let adapter = |guid: &str, index: u32, kind: &str| Adapter {
            guid: guid.into(),
            index,
            kind: kind.into(),
            if_type: if kind == "Loopback" { 24 } else { 6 },
            status: 1,
            physical: kind == "Ethernet",
            ips: vec!["192.0.2.1/24".into()],
            ..Default::default()
        };
        let a = adapter("A", 8, "Ethernet");
        let b = adapter("B", 6, "Virtual");
        let lo = adapter("L", 1, "Loopback");
        let down = Adapter {
            status: 2,
            ..adapter("D", 2, "Ethernet")
        };
        let all = vec![lo.clone(), down.clone(), b.clone(), a.clone()];
        let scope = |key| local_selection(all.clone(), key);
        assert_eq!(scope("two").unwrap(), vec![a.clone(), b.clone()]);
        assert_eq!(scope("all").unwrap(), all);
        assert_eq!(scope("ethernet").unwrap(), vec![a.clone()]);
        assert_eq!(
            scope("active").unwrap(),
            vec![lo.clone(), b.clone(), a.clone()]
        );
        assert_eq!(scope("{A}; b").unwrap(), vec![b, a.clone()]);
        for bad in ["", ";", "A,A", "a;A", "A,C", "unknown"] {
            assert!(scope(bad).is_err());
        }
        assert!(local_selection(vec![a.clone(), down], "two").is_err());
        assert!(local_selection(vec![a.clone(), a], "active").is_err());
    }
}
