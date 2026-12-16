//! Offline replay across the same frozen-adapter, table, analysis and
//! publication boundaries used by the local reader. No IP Helper calls.
use super::*;
use crate::{audit::run, reports::archive, storage::exchange, system::scope::TableScope};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Corpus {
    before: Vec<Adapter>,
    current: Vec<Adapter>,
    selected: Vec<String>,
    start: Time,
    end: Time,
    neighbors: Vec<(u64, u32, Neighbor)>,
    routes: Vec<(u64, u32, Route)>,
    sockets: Vec<Socket>,
}
fn replay(input: Corpus) -> Result<Local> {
    ensure!(
        input.start > 0
            && input.end.checked_sub(input.start) == Some(60_000)
            && input.before.len() <= 16
            && input.current.len() <= 16
            && input
                .before
                .iter()
                .chain(&input.current)
                .all(|a| a.guid.starts_with("DEMO-") && a.name.ends_with(" DEMO")),
        "Oczekiwano zestawu interfejsów DEMO."
    );
    let profile = LocalProfile {
        profile: Profile::Full,
        selection: Some(input.selected),
        ..Default::default()
    };
    let selected = run::freeze(&profile, &input.before, true)?;
    let mut local = Local {
        start: input.start,
        end: input.end,
        recorder: "Zapis tabel DEMO. Dane historyczne bez obserwacji na żywo.".into(),
        ..Default::default()
    };
    let filter = TableScope::resolve(&selected.cards, &input.current, &mut local)?;
    for (luid, index, row) in input.neighbors {
        filter.neighbor(&mut local, (luid, index), row);
    }
    for (luid, index, row) in input.routes {
        filter.route(&mut local, (luid, index), row);
    }
    filter.sockets(input.sockets, &mut local);
    for a in &selected.cards {
        let status = if local.lost.contains(&a.guid) {
            "przerwano"
        } else {
            "dane historyczne"
        };
        local.states.insert(a.guid.clone(), status.into());
    }
    Ok(local)
}

pub fn verify(input: &Path, out: &Path) -> Result<()> {
    let path = std::path::absolute(input)?;
    system::check_local_input(&path)?;
    let src = sources::bounded_read(&path, 512 * 1024)?;
    let local = replay(serde_json::from_slice(&src)?)?;
    let at = local.end;
    let mut p = Project::new("Zakres kart DEMO", "Zakres DEMO", "Odbiór DEMO");
    p.demo = true;
    let id = run::analyze(&mut p, local, Profile::Full, at, &[])?;
    for k in Kind::ALL {
        let issued = archive::create(&mut p, id, k, &Default::default())?;
        export_training_edition(&issued, out, 1.5)?;
    }
    let file = out.join("Scope-DEMO.nexora");
    storage::save(&file, &p, &Key::default(), None, Purpose::Project)?;
    let loaded = storage::load(&file, "")?.project;
    ensure!(
        p.data == loaded.data
            && p.snapshots == loaded.snapshots
            && p.reports == loaded.reports
            && p.blobs == loaded.blobs,
        "Niezgodne ponowne otwarcie."
    );
    let (part, kind) = exchange::select(
        &loaded,
        &exchange::Selection {
            snapshot: Some(id),
            ..Default::default()
        },
    )?;
    storage::save(
        &out.join("Selection-DEMO.nexora"),
        &part,
        &Key::default(),
        None,
        kind,
    )?;
    let (anon, kind) = exchange::select(
        &loaded,
        &exchange::Selection {
            anonymous: true,
            ..Default::default()
        },
    )?;
    storage::save(
        &out.join("Anonymous-DEMO.nexora"),
        &anon,
        &Key::default(),
        None,
        kind,
    )?;
    dump(&loaded, out, false, Instant::now())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn corpus() -> Corpus {
        serde_json::from_str(include_str!("../../validation/scope.json")).unwrap()
    }
    #[test]
    fn lost_device_new_hardware_and_duplicate_addresses_stay_unassigned() {
        let local = replay(corpus()).unwrap();
        assert_eq!(local.cards.len(), 1);
        assert!(local.incomplete);
        assert_eq!(local.lost, ["DEMO-GUID-C"]);
        assert_eq!(local.neighbors.len(), 1);
        assert_eq!(local.routes.len(), 2);
        assert_eq!(local.sockets.len(), 8);
        assert_eq!(local.review.len(), 2);
        assert_eq!(local.unassigned, 2);
        assert_eq!(local.redacted, 10);
        let text = serde_json::to_string(&local).unwrap();
        for marker in [
            "DEMO-GUID-B",
            "DEMO-GUID-D",
            "DEMO-GUID-E",
            "10.77.66.55",
            "::cafe",
            "::55",
            "10.77.66.44",
            "10.77.66.45",
        ] {
            assert!(!text.contains(marker));
        }
    }
    #[test]
    fn duplicate_guid_or_ambiguous_kernel_identity_never_authorize_lookup() {
        for same_guid in [false, true] {
            let mut input = corpus();
            let mut clone = input.current[0].clone();
            if same_guid {
                clone.index += 30;
                clone.luid += 30;
            } else {
                clone.guid = "DEMO-FOREIGN".into();
            }
            input.current.push(clone);
            let local = replay(input).unwrap();
            assert!(local.cards.is_empty() && local.lost.len() == 2);
            assert!(
                local.sockets.is_empty()
                    && local.review.is_empty()
                    && local.routes.is_empty()
                    && local.neighbors.is_empty()
            );
        }
    }
}
