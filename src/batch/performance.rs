//! Fixed synthetic inventory and links. Normal file import, persistence, layout
//! and export functions are timed without any network access or GUI shortcuts.
use super::*;
use sources::{
    feed::{self, Mapping},
    tables,
};
use std::fmt::Write as _;
use storage::exchange::Resolution;
use topology::presentation::{self, GroupBy};
const EPOCH: Time = 1700000000000;
const DOMAIN: &str = "DEMO-LAB";
const SEED: Id = Id::from_u128(0x64656d6f_2d70_4572_8601_000000000001);
fn id(n: usize) -> Id {
    stable(SEED, &format!("asset/{n}"))
}
fn fixture(count: usize) -> (String, String) {
    let mut devices = String::from(
        "uuid;name;role;asset_id;site;station;cabinet;zone;serial;ip;vendor;model;firmware;owner;at\r\n",
    );
    let mut links = String::from("uuid;from;to;port_a;port_b;medium;label;at\r\n");
    for i in 0..count {
        let station = i / 20;
        let unit = i % 20;
        let role = match unit {
            0 => "switch",
            1 => "plc",
            2 => "logger",
            3 => "meter",
            _ => "inverter",
        };
        let name = if i == 0 {
            "Rozdzielnia Łódź • DEMO — pole główne z podwójnym zasilaniem, nadzór i sygnalizacja"
        } else {
            "Zespół testowy"
        };
        write!(devices,"{};{name} {i:05};{role};U-{i:05};DEMO;S-{station:03};R-{};OT;00{i:06};2001:db8:1::{:x};DEMO;M-{unit};1.2.{unit};O&M;{EPOCH}\r\n",id(i),unit/10,i+1).unwrap();
        if i != 0 {
            let (parent, port) = if unit == 0 {
                (((station - 1) / 4) * 20, 20 + (station - 1) % 4)
            } else {
                (i - unit, unit)
            };
            write!(
                links,
                "{};{};{};P{port:02};U;SM;L-{i:05};{EPOCH}\r\n",
                stable(SEED, &format!("link/{i}")),
                id(parent),
                id(i)
            )
            .unwrap();
        }
    }
    (devices, links)
}
fn elapsed(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.
}
fn ingest(p: Project, name: &str, section: &str, buf: &[u8], expected: usize) -> Result<Project> {
    if expected == 0 {
        return Ok(p);
    }
    let m = Mapping::new(section, DOMAIN);
    let parsed = feed::prepare(&p, name, buf, &m, || false)?;
    ensure!(
        parsed.preview.new.len() == expected && parsed.preview.rejected.is_empty(),
        "Niepoprawny import {section} {} / {expected}. {:?}",
        parsed.preview.new.len(),
        parsed.preview.rejected.first()
    );
    parsed.apply(&p, Resolution::Keep)
}
pub(super) fn measure(n: usize, out: &Path) -> Result<()> {
    ensure!(n <= 10_000, "Limit testu to 10 000 aktywów.");
    let m = n.saturating_sub(1);
    let mut project = Project::new(&format!("DEMO • {n} urządzeń"), "DEMO", "Pomiary DEMO");
    project.demo = true;
    project.id = SEED;
    let (a, b) = fixture(n);
    let input_assets = hash(&a);
    let input_links = hash(&b);
    write_new(&out.join("assets.csv"), a)?;
    write_new(&out.join("links.csv"), b)?;
    let start = Instant::now();
    for (name, section, count) in [("assets.csv", "asset", n), ("links.csv", "cable", m)] {
        let data = sources::bounded_read(&out.join(name), sources::MAX_FILE)?;
        project = ingest(project, name, section, &data, count)?;
    }
    let import_ms = elapsed(start);
    ensure!(
        project.data.assets.len() == n && project.data.records.len() == m,
        "Niezgodny rejestr."
    );
    let start = Instant::now();
    let graph = topology::derive(project.id, &project.data, &Local::default(), EPOCH)
        .projection(View::Overview, "");
    let graph_ms = elapsed(start);
    ensure!(
        graph.links.len() == m
            && graph.nodes.len() == n
            && graph.links.iter().all(|l| !l.is_cable()),
        "Nieoczekiwany graf {} / {}.",
        graph.nodes.len(),
        graph.links.len()
    );
    let start = Instant::now();
    let pos = topology::positions(&graph, Layout::Layered, &project.map.pins);
    let layout_ms = elapsed(start);
    ensure!(
        pos.len() == n && pos.values().flatten().all(|v| v.is_finite()),
        "Braki układu."
    );
    let start = Instant::now();
    let groups = presentation::aggregate(
        project.id,
        &graph,
        &project.data,
        GroupBy::Auto,
        &Ids::new(),
        false,
    );
    let grouped = topology::positions(&groups.graph, Layout::Layered, &project.map.pins);
    let _index = topology::SpatialIndex::build(&groups.graph, &grouped);
    let aggregate_ms = elapsed(start);
    ensure!(
        groups.parent.len() == n
            && groups
                .bundles
                .values()
                .chain(groups.inside.values())
                .map(Vec::len)
                .sum::<usize>()
                == m,
        "Utrata danych po grupowaniu."
    );
    let start = Instant::now();
    let fields = [
        "name", "role", "asset_id", "site", "station", "cabinet", "zone", "serial", "ip", "vendor",
        "model", "firmware", "owner",
    ]
    .map(str::to_owned);
    let table = tables::inventory(&project, None, Some(&fields));
    write_new(
        &out.join("Inventory.csv"),
        tables::csv_bytes(&table, tables::UNIVERSAL)?,
    )?;
    let csv_ms = elapsed(start);
    let start = Instant::now();
    let graphml = reports::graphml(&graph, &pos);
    let graph_sha = hash(&graphml);
    write_new(&out.join("Map.graphml"), graphml)?;
    let graphml_ms = elapsed(start);
    let start = Instant::now();
    let path = out.join("Workload-DEMO.nexora");
    storage::save(&path, &project, &Key::default(), None, Purpose::Project)?;
    let save_ms = elapsed(start);
    let start = Instant::now();
    let loaded = storage::load(&path, "")?.project;
    let reload_ms = elapsed(start);
    ensure!(loaded == project, "Dane zmieniły się podczas zapisu.");
    write_new(
        &out.join("performance.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "assets":n,"links":m,"grouped_nodes":grouped.len(),"grouped_links":groups.graph.links.len(),
            "input_assets":input_assets,"input_links":input_links,"graph_sha":graph_sha,
            "import_ms":import_ms,"graph_ms":graph_ms,"layout_ms":layout_ms,"aggregate_ms":aggregate_ms,
            "csv_ms":csv_ms,"graphml_ms":graphml_ms,"save_ms":save_ms,"reload_ms":reload_ms,
            "process":system::process_stats()?,"version":env!("CARGO_PKG_VERSION")
        }))?,
    )
}
#[test]
fn pipeline_sizes() {
    for n in [0, 1, 10, 50, 500] {
        let d = tempfile::tempdir().unwrap();
        measure(n, d.path()).unwrap();
    }
}

/// A complete, independently verifiable publication at the requested scale.
/// Uses only the deterministic built-in input. No external files or integrations.
pub(super) fn report_size(count: usize, out: &Path) -> Result<()> {
    use reports::archive::{self, OpenReport};
    let begin = Instant::now();
    measure(count, out)?;
    let mut p = storage::load(&out.join("Workload-DEMO.nexora"), "")?.project;
    ensure!(
        p.demo && p.id == SEED,
        "Wyłącznie lokalny zestaw szkoleniowy."
    );
    p.site="DEMO • Łódź • Obiekt fotowoltaiczny z oddzielną sekcją przyłączeniową i rozdzielnią główną im. Żółkiewskiego".into();
    p.author = "Zespół utrzymania instalacji • badanie liczności".into();
    let local = Local {
        incomplete: true,
        ..Default::default()
    };
    let sid = p.snapshot(Profile::Full, local, now());
    let mut cases = Vec::new();
    for kind in Kind::ALL {
        let start = Instant::now();
        let r = archive::create(&mut p, sid, kind, &Default::default())
            .with_context(|| format!("{} • publikacja", kind.code()))?;
        let stats = serde_json::json!({
            "kind":r.meta.kind,"id":r.meta.id,"model":r.meta.model,"sha256":r.meta.pdf,
            "pages":r.edition.pages.len(),"bytes":r.pdf.len(),"number":r.meta.number,
            "rows":r.document().sections.iter().map(|s|s.rows.len()).sum::<usize>(),
            "create_ms":elapsed(start),"process":system::process_stats()?
        });
        write_new(
            &out.join(format!("create-{}.json", kind.code())),
            serde_json::to_vec_pretty(&stats)?,
        )?;
        cases.push(stats);
    }
    let file = out.join("Reports-DEMO.nexora");
    let start = Instant::now();
    storage::save(&file, &p, &Key::default(), None, Purpose::Project)?;
    let save_ms = elapsed(start);
    let start = Instant::now();
    let loaded = storage::load(&file, "")?.project;
    let reload_ms = elapsed(start);
    ensure!(p == loaded, "Zmiana zbioru podczas odczytu.");
    drop(p);
    let scale = if count > 500 { 1.0 } else { 1.5 };
    for (meta, stats) in loaded.reports.iter().zip(&mut cases) {
        let start = Instant::now();
        let r = OpenReport::read(&loaded, meta.id)?;
        super::export_training_edition(&r, out, scale)
            .with_context(|| format!("{} • odczyt i eksport", meta.kind))?;
        stats["read_export_ms"] = serde_json::json!(elapsed(start));
        stats["rendered_pages"] = serde_json::json!(r.edition.pages.len());
    }
    write_new(
        &out.join("editions.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "assets":count,"snapshot":sid,"save_ms":save_ms,"reload_ms":reload_ms,
            "scale":scale,"editions":cases,"elapsed_ms":elapsed(begin),"process":system::process_stats()?
        }))?,
    )
}
