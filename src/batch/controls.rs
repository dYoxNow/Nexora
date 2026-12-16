//! Explicit offline acceptance runner. No network client, socket or resolver.
//! Interpret supplied HTTP byte streams and observation facts in DEMO only.
use super::*;
use crate::{
    audit::perimeter::{self, Check, CheckState},
    reports::archive,
    sources::feed,
    storage::{exchange::Resolution, settings::OnlinePrefs},
    system::online,
};
use serde::Deserialize;
use serde_json::json;
use zeroize::Zeroizing;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Case {
    case: String,
    reply: String,
    ipv6: bool,
    index: usize,
    snapshot: usize,
    stale: bool,
    unverified: bool,
    repeat: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inputs {
    tests: Vec<Case>,
    responses: BTreeMap<String, String>,
}

fn samples(f: &Inputs, row: &Case, local: &Local) -> Result<Vec<Check>> {
    if row.reply == "none" {
        return Ok(vec![]);
    }
    let card = local
        .cards
        .get(row.index)
        .context("Brak karty szkoleniowej.")?;
    let mut profile = OnlinePrefs::default();
    online::cloudflare(&mut profile, row.ipv6);
    profile.check_guid = card.guid.clone();
    let (code, state) = match row.reply.as_str() {
        "timeout" => (0, CheckState::Timeout),
        "tls" => (0, CheckState::TlsError),
        reply => {
            let wire = f
                .responses
                .get(reply)
                .context("Brak odpowiedzi demonstracyjnej.")?;
            online::read_check(&profile, &mut wire.as_bytes()).unwrap_or((0, CheckState::Blocked))
        }
    };
    let check = Check {
        guid: card.guid.clone(),
        at: if row.stale {
            local.start.saturating_sub(1)
        } else {
            local.end
        },
        verified_interface: !row.unverified,
        host: profile.check_host,
        ip: profile.check_addr.parse()?,
        state,
        code,
    };
    Ok(vec![check; if row.repeat { 2 } else { 1 }])
}
pub fn verify(input: &Path, out: &Path) -> Result<()> {
    let root = std::path::absolute(input)?;
    let source = root.join("Input-DEMO.nexora");
    let replies = root.join("replies.json");
    let export = root.join("edge.rsc");
    for path in [&source, &replies, &export] {
        system::check_local_input(path)?;
    }
    let base = storage::load(&source, "")?.project;
    ensure!(
        base.demo
            && base.name == "Kontrola decyzji DEMO"
            && base.snapshots.len() == 4
            && base.reports.is_empty()
            && base.data.sources.is_empty()
            && base.data.files.is_empty()
            && base.blobs.is_empty()
            && base.data.assets.len() == 2,
        "Wymagany niezależny zestaw szkoleniowy."
    );
    let input = Zeroizing::new(sources::bounded_read(&replies, 1024 * 1024)?);
    let fixtures: Inputs = serde_json::from_slice(&input)?;
    ensure!((1..=64).contains(&fixtures.tests.len()), "Limit testów.");
    let initial = &base.snapshots[0];
    let mut project = base.clone();
    project.snapshots.clear();
    project.history.clear();
    project.data = initial.register.clone();
    let device = project
        .data
        .assets
        .values()
        .find(|a| a.domain == "SPV-A")
        .context("Brak routera szkoleniowego.")?
        .id;
    let mapping = feed::Mapping {
        asset: Some(device),
        observed: initial.cutoff - 1000,
        ..feed::Mapping::new("routeros", "SPV-A")
    };
    let raw = sources::bounded_read(&export, 1024 * 1024)?;
    let config = feed::prepare(&project, "edge.rsc", &raw, &mapping, || false)?;
    project = config.apply(&project, Resolution::Keep)?;
    let mut decisions = vec![];
    for test in &fixtures.tests {
        let s = base
            .snapshots
            .get(test.snapshot.max(1) - 1)
            .context("Błędny numer migawki DEMO.")?;
        ensure!(
            s.local.cards.len() <= 16 && s.register.records.len() < 2000,
            "Limit danych testowych."
        );
        let checks = samples(&fixtures, test, &s.local)?;
        let mut view = base.clone();
        view.data = s.register.clone();
        let data = perimeter::internet(&view, &s.local, &checks);
        decisions.push(json!({"case":test.case,"items":data}));
    }
    let checks = samples(&fixtures, &fixtures.tests[0], &initial.local)?;
    let id = audit::run::analyze(
        &mut project,
        initial.local.clone(),
        Profile::Full,
        initial.cutoff,
        &checks,
    )?;
    let (list, rejections) = perimeter::public_list(&project.data, initial.cutoff);
    for kind in [Kind::Wan, Kind::Router, Kind::Ksc, Kind::Requirements] {
        let edition = archive::create(&mut project, id, kind, &Default::default())?;
        write_new(
            &out.join(format!("DEMO-{}.pdf", kind.code())),
            edition.pdf.as_slice(),
        )?;
    }
    let path = out.join("Controls-DEMO.nexora");
    storage::save(&path, &project, &Key::default(), None, Purpose::Project)?;
    let saved = storage::load(&path, "")?.project;
    ensure!(
        saved.demo
            && saved.data == project.data
            && saved.reports == project.reports
            && saved.snapshots == project.snapshots,
        "Błąd odtworzenia."
    );
    for r in &saved.reports {
        archive::OpenReport::read(&saved, r.id)?;
    }
    write_new(
        &out.join("observed.json"),
        serde_json::to_vec_pretty(&json!({
            "synthetic":true,"external_requests":false,"policy":decisions,
            "public":list,"excluded":rejections.len()
        }))?,
    )
}
