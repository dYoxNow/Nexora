//! The same steps drive the Windows UI, passive CLI and synthetic acceptance
//! fixtures. Scope is fixed before sampling. Late files wait for the next run.
use super::{
    Control, Progress, Scope, changes, collect, operations,
    perimeter::{self, Check},
    rules,
};
use crate::{
    catalog,
    domain::*,
    reports::{Kind, archive},
    sources::{self, feed},
    storage::{self, exchange::Resolution, settings::LocalProfile},
    system::online,
};
use anyhow::{Context, Result, ensure};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::UNIX_EPOCH;

#[derive(Clone, Debug, Default)]
pub struct Outcome {
    pub snapshot: Id,
    pub imported: usize,
    pub failed: usize,
    pub reports: Vec<Id>,
    pub warnings: Vec<String>,
    pub cancelled: bool,
    /// Every requested document was assembled. A complete run can
    /// still have partial evidence, e.g. after losing a selected adapter.
    pub completed: bool,
    pub resumed_reports: bool,
    pub partial: bool,
}
impl Outcome {
    fn before_start() -> Self {
        Self {
            cancelled: true,
            warnings: vec![
                "Anulowano przed rozpoczęciem odczytu. Nie utworzono nowej migawki.".into(),
            ],
            ..Default::default()
        }
    }
    fn issue(&mut self, why: &str) {
        self.failed += 1;
        self.warnings.push(clip(&catalog::safe_text(why), 512))
    }
}
fn inputs(p: &mut Project, profile: &LocalProfile, cutoff: Time, ctl: &Control, out: &mut Outcome) {
    if let Some(dir) = &profile.watched {
        match feed::watch(p, dir, &profile.watch_domain, cutoff, || ctl.cancelled()) {
            Ok((n, bad)) => {
                out.imported += n;
                if bad > 0 {
                    out.failed += bad;
                    out.warnings.push(format!(
                        "Pominięte pliki XML • {bad}. Sprawdź kwarantannę i pliki w trakcie zapisu."
                    ));
                }
            }
            Err(_) => out
                .issue("Nie ukończono odczytu folderu XML. Sprawdź uprawnienia, zakres i limity."),
        }
    }
    let mut bytes = 0;
    for (i, input) in profile
        .assigned
        .iter()
        .enumerate()
        .filter(|(_, f)| f.enabled)
    {
        if ctl.cancelled() {
            break;
        }
        let path = &input.path;
        let read = (|| -> Result<()> {
            ensure!(
                crate::system::check_local_input(path).is_ok(),
                "Wybierz lokalną kopię źródła."
            );
            let meta = std::fs::symlink_metadata(path)?;
            ensure!(
                meta.is_file() && !meta.is_symlink(),
                "Nie znaleziono zwykłego pliku."
            );
            bytes += meta.len().min(sources::MAX_FILE + 1);
            ensure!(bytes <= 512 * 1024 * 1024 && i < 500, "Limit odczytu.");
            let modified = meta.modified()?.duration_since(UNIX_EPOCH)?.as_millis() as Time;
            ensure!(modified <= cutoff, "Plik po odcięciu migawki.");
            let name = path.file_name().context("Brak nazwy.")?.to_string_lossy();
            let data = zeroize::Zeroizing::new(sources::stabilized(path)?);
            ensure!(
                path.metadata()?.modified()? == meta.modified()?,
                "Trwa zapis pliku."
            );
            let staged = feed::prepare(p, &name, &data, &input.mapping, || ctl.cancelled());
            let plan = match staged {
                Ok(plan) if plan.preview.rejected.is_empty() => plan,
                _ => {
                    if !ctl.cancelled() {
                        feed::quarantine(
                            p,
                            &name,
                            &input.mapping.domain,
                            &data,
                            "Wymagana kontrola danych i profilu mapowania.",
                        );
                    }
                    anyhow::bail!("Niepoprawny plik.")
                }
            };
            if !plan.preview.duplicate {
                // A reimport can add evidence, but an editable workbook requires
                // an explicit operator decision before changing existing fields.
                ensure!(
                    plan.preview.updated.is_empty() && plan.preview.conflicts.is_empty(),
                    "Wymagany ręczny przegląd."
                );
                *p = plan.apply(p, Resolution::Keep)?;
                out.imported += 1;
            }
            Ok(())
        })();
        if read.is_err() {
            out.issue(&format!(
                "Źródło nr {} pominięte. Sprawdź dostęp, datę, wersje i podgląd importu.",
                i + 1
            ));
        }
    }
}
fn replace_results(p: &mut Project, derived: Vec<Record>) -> Result<()> {
    let reg = p.reg();
    let keep: Ids = reg
        .assets
        .values()
        .flat_map(|a| a.links.iter().copied())
        .chain(
            reg.records
                .values()
                .filter(|r| !catalog::computed(&r.section))
                .flat_map(|r| r.refs.iter().copied()),
        )
        .collect();
    reg.records.retain(|id, r| {
        if !catalog::computed(&r.section) {
            return true;
        }
        if keep.contains(id) {
            // Keep only a neutral reference. A later selection may exclude the
            // previously observed Windows interface. The old snapshot stays intact.
            r.section = "archived".into();
            r.data = fields([("name", "Pozycja wcześniejszej migawki")]);
            r.domain = "history".into();
            r.refs.clear();
            r.asset = None;
            r.source = None;
            return true;
        }
        false
    });
    for r in derived {
        ensure!(
            reg.records
                .get(&r.id)
                .is_none_or(|old| old.section == "archived" || old == &r),
            "Kolizja identyfikatorów wyników. Zachowano poprzednią migawkę."
        );
        reg.records.insert(r.id, r);
    }
    Ok(())
}
pub fn analyze(
    p: &mut Project,
    local: Local,
    profile: Profile,
    at: Time,
    checks: &[Check],
) -> Result<Id> {
    let mut derived = operations::derive(p, &local, at);
    derived.extend(perimeter::internet(p, &local, checks));
    derived.extend(rules::assess(p, at, profile != Profile::Quick));
    if let Some(last) = p.latest() {
        let next = Snapshot {
            site: p.site.clone(),
            origin: p.id,
            cutoff: at,
            register: p.data.clone(),
            local: local.clone(),
            ..Default::default()
        };
        derived.extend(changes::between(p.id, last, &next));
    }
    let mut work = p.clone();
    replace_results(&mut work, derived)?;
    let id = work.snapshot(profile, local, at);
    let current = Arc::make_mut(
        work.snapshots
            .last_mut()
            .context("Brak migawki obliczeń.")?,
    );
    current
        .versions
        .insert("operations".into(), operations::VERSION.into());
    current
        .versions
        .insert("vpn".into(), crate::vpn::VERSION.into());
    storage::validate(&work, false)?;
    *p = work;
    Ok(id)
}
pub fn reports_for(profile: &LocalProfile) -> Vec<Kind> {
    if profile.profile == Profile::Custom {
        let picks: Vec<_> = Kind::ALL
            .into_iter()
            .filter(|k| profile.custom_reports.iter().any(|c| c == k.code()))
            .collect();
        if !picks.is_empty() {
            return picks;
        }
    }
    Kind::for_profile(profile.profile)
}
pub fn freeze(profile: &LocalProfile, visible: &[Adapter], passive: bool) -> Result<Scope> {
    let ids = profile
        .selection
        .as_ref()
        .context("Sprawdź i zatwierdź proponowany wybór kart.")?;
    ensure!(!ids.is_empty(), "Wybierz kartę Windows.");
    let mut cards = Vec::new();
    let mut unique = BTreeSet::new();
    for id in ids {
        ensure!(
            !id.is_empty() && unique.insert(id),
            "Pusty lub powtórzony GUID."
        );
        let mut matched = visible.iter().filter(|a| a.guid == *id);
        let a = matched
            .next()
            .context("Zaznaczona karta jest niedostępna. Sprawdź zakres.")?;
        ensure!(
            matched.next().is_none(),
            "Niejednoznaczny identyfikator karty."
        );
        let mut selected = a.clone();
        selected.freeze_vpn(
            profile.vpn.get(id).copied(),
            profile.vpn_sites.get(id).copied().unwrap_or_default(),
        )?;
        cards.push(selected);
    }
    Ok(Scope {
        cards,
        profile: profile.profile,
        duration: profile
            .seconds
            .unwrap_or_else(|| profile.profile.duration())
            .clamp(1, 3600),
        observe: !profile.observation_disabled,
        passive_only: passive,
        nmap_path: profile.nmap.clone(),
    })
}
// Persist the exact list with its immutable source before starting a
// potentially long sequence of editions. Preferences can legitimately
// change between interruption and resumption, or on another computer.
fn set_plan(s: &mut Snapshot, profile: &LocalProfile) {
    let list = reports_for(profile)
        .into_iter()
        .map(Kind::code)
        .collect::<Vec<_>>()
        .join(" ");
    s.versions.insert("report_plan".into(), list);
}
fn recorded_plan(s: &Snapshot, profile: &LocalProfile) -> Result<Vec<Kind>> {
    if let Some(list) = s.versions.get("report_plan") {
        ensure!(list.len() <= 256, "Nieprawidłowy plan raportów migawki.");
        let mut plan = Vec::new();
        for code in list.split_ascii_whitespace() {
            let kind = Kind::ALL
                .into_iter()
                .find(|k| k.code() == code)
                .context("Brak właściwego szablonu raportu.")?;
            ensure!(!plan.contains(&kind), "Powtórzony raport w planie migawki.");
            plan.push(kind);
        }
        ensure!(!plan.is_empty(), "Brak raportów w planie migawki.");
        return Ok(plan);
    }
    ensure!(
        s.profile == profile.profile,
        "Wybierz pierwotny profil migawki."
    );
    Ok(reports_for(profile))
}
fn checkpoint(
    p: &mut Project,
    stage: &str,
    save: &mut impl FnMut(&Project) -> Result<()>,
    out: &mut Outcome,
) {
    if stage == "reports" {
        p.prefs
            .insert("audit_snapshot".into(), out.snapshot.to_string());
    } else {
        p.prefs.remove("audit_snapshot");
    }
    if stage.is_empty() {
        p.prefs.remove("audit_stage");
    } else {
        p.prefs.insert("audit_stage".into(), stage.into());
    }
    p.touch();
    if let Err(e) = save(p) {
        out.issue(&format!(
            "Zapis etapu niepotwierdzony. Zachowaj kopię lokalną. {e}"
        ))
    }
}
pub fn execute(
    p: &mut Project,
    scope: &Scope,
    profile: &LocalProfile,
    ctl: &Control,
    progress: impl Fn(Progress) + Sync,
    mut save: impl FnMut(&Project) -> Result<()>,
) -> Result<Outcome> {
    if ctl.cancelled() {
        return Ok(Outcome::before_start());
    }
    ensure!(
        !scope.cards.is_empty() && scope.profile == profile.profile,
        "Wybierz kartę i potwierdź profil audytu."
    );
    let mut out = Outcome::default();
    let cutoff = now();
    p.prefs.insert("audit_start".into(), cutoff.to_string());
    checkpoint(p, "collect", &mut save, &mut out);
    let project = p.id;
    let (reading, https, live) = std::thread::scope(|s| {
        let local = s.spawn(|| collect(scope, ctl, &progress));
        let recorder = (!scope.passive_only && scope.observe && !ctl.stopped()).then(|| {
            s.spawn(|| {
                crate::system::pktmon::collect(
                    project,
                    &scope.cards,
                    scope.duration,
                    profile.allow_elevation,
                    ctl,
                )
            })
        });
        let test = (!scope.passive_only && profile.online.check_enabled && !ctl.cancelled())
            .then(|| s.spawn(|| online::check(&profile.online, &scope.cards, ctl)));
        if !ctl.cancelled() {
            inputs(p, profile, cutoff, ctl, &mut out);
        }
        (
            local.join(),
            test.map(|v| v.join()),
            recorder.map(|v| v.join()),
        )
    });
    let mut local = reading.map_err(|_| anyhow::anyhow!("Przerwano odczyt Windows."))??;
    let mut checks = vec![];
    clear_prior_live(p);
    if let Some(results) = live {
        match results {
            Ok(data) => {
                local.recorder = data.description;
                local.incomplete |= data.interrupted;
                for set in data.sets {
                    let Some(a) = local.cards.iter().find(|c| c.guid == set.guid) else {
                        out.issue("Utracono zakres bieżącej próbki.");
                        continue;
                    };
                    if local.lost.contains(&set.guid)
                        || set.source.domain != a.net()
                        || set.source.kind != "PktMon"
                        || set.records.iter().any(|r| {
                            r.domain != a.net()
                                || r.source != Some(set.source.id)
                                || !matches!(
                                    r.section.as_str(),
                                    "arp" | "lldp" | "capture" | "traffic_series" | "flow"
                                )
                        })
                    {
                        out.issue("Nie potwierdzono przypisania próbki do wybranej karty. Pominięto metadane.");
                        continue;
                    }
                    ensure!(
                        set.source.sha256 == hash(serde_json::to_vec(&set.records)?),
                        "Niespójna suma metadanych."
                    );
                    let status = if !set.source.complete {
                        "metadane częściowe"
                    } else {
                        "obserwacja metadanych"
                    };
                    if !ctl.cancelled() {
                        local.states.insert(set.guid, status.into());
                    }
                    local.end = local.end.max(set.source.observed);
                    let reg = p.reg();
                    reg.sources.insert(set.source.id, set.source);
                    for r in set.records {
                        reg.records.insert(r.id, r);
                    }
                }
            }
            Err(_) => {
                local.recorder = "Błąd obserwacji. Pozostawiono liczniki.".into();
                out.issue("Błąd rejestratora.")
            }
        }
    }
    match https {
        Some(Ok(Ok(Some(v)))) => {
            local.end = local.end.max(v.at);
            checks.push(v)
        }
        Some(Ok(Err(e))) => out.issue(&format!("Pominięto kontrolę celu HTTPS. {e}")),
        Some(Err(_)) => out.issue("Nie ukończono kontroli wskazanego celu HTTPS."),
        _ => {}
    }
    out.cancelled = ctl.cancelled();
    if out.cancelled {
        out.warnings
            .push("Anulowano. Zachowano już uzyskane dane. Wznowienie rozpoczyna nowe okno.".into())
    }
    progress(Progress::new(
        "Analiza źródeł i zakresu",
        0.67,
        p.data.sources.len(),
    ));
    checkpoint(p, "analyze", &mut save, &mut out);
    local.incomplete |= out.cancelled || out.failed > 0;
    local.issues.extend(out.warnings.iter().cloned());
    let mut window = now().max(local.end);
    if window < cutoff {
        window = cutoff;
        local.incomplete = true;
        local
            .issues
            .push("Niespójny zegar systemowy pomiaru.".into())
    }
    progress(Progress::new(
        "Topologia, polityki i zmiany",
        0.71,
        p.data.assets.len(),
    ));
    out.snapshot = analyze(p, local, scope.profile, window, &checks)?;
    let snapshot = Arc::make_mut(p.snapshots.last_mut().context("Brak migawki audytu.")?);
    set_plan(snapshot, profile);
    snapshot.versions.extend(fields([
        ("file_cutoff", &iso(cutoff)),
        ("metrics", "1"),
        ("topology", "1"),
    ]));
    checkpoint(p, "reports", &mut save, &mut out);
    finish(p, profile, ctl, progress, &mut save, &mut out)?;
    Ok(out)
}

fn finish(
    p: &mut Project,
    profile: &LocalProfile,
    ctl: &Control,
    progress: impl Fn(Progress),
    save: &mut impl FnMut(&Project) -> Result<()>,
    out: &mut Outcome,
) -> Result<()> {
    let snapshot = p
        .snapshots
        .iter()
        .find(|s| s.id == out.snapshot)
        .context("Brak migawki audytu.")?;
    out.partial = snapshot.incomplete || snapshot.local.incomplete;
    let sampling_cancelled = out.cancelled;
    let plan = recorded_plan(snapshot, profile)?;
    let mut missing = false;
    for (i, kind) in plan.iter().copied().enumerate() {
        if ctl.cancelled() {
            out.cancelled = true;
            break;
        }
        progress(Progress::new(
            "Skład dokumentacji",
            0.76 + 0.20 * i as f32 / plan.len() as f32,
            i,
        ));
        if ctl.cancelled() {
            out.cancelled = true;
            break;
        }
        if let Some(r) = p
            .reports
            .iter()
            .find(|r| r.snapshot == out.snapshot && r.kind == kind.code())
        {
            out.reports.push(r.id);
            continue;
        }
        match archive::create(p, out.snapshot, kind, &archive::Options::default()) {
            Ok(r) => out.reports.push(r.meta.id),
            Err(e) => {
                missing = true;
                out.issue(&format!("Nie zapisano raportu {}. {e}", kind.code()));
            }
        }
    }
    out.cancelled |= !ctl.begin_commit();
    if out.cancelled && out.reports.is_empty() {
        // Cancelling the presentation step cannot invalidate an already
        // recorded observation or change an issued report's source data.
        if let Some(r) = p
            .reports
            .iter()
            .find(|r| r.snapshot == out.snapshot && r.kind == Kind::Summary.code())
        {
            out.reports.push(r.id);
        } else {
            match archive::create(p, out.snapshot, Kind::Summary, &archive::Options::default()) {
                Ok(r) => out.reports.push(r.meta.id),
                Err(e) => out.issue(&format!("Nie zapisano skrótu częściowego. {e}")),
            }
        }
    }
    progress(Progress::new(
        "Zapis migawki i raportów",
        0.98,
        out.reports.len(),
    ));
    let state = if sampling_cancelled {
        "interrupted"
    } else if missing || out.cancelled {
        "reports"
    } else {
        ""
    };
    checkpoint(p, state, save, out);
    out.completed = !missing && !out.cancelled && out.reports.len() == plan.len();
    progress(Progress::new("Zakończono", 1., out.reports.len()));
    Ok(())
}
pub fn resume_reports(
    p: &mut Project,
    profile: &LocalProfile,
    ctl: &Control,
    progress: impl Fn(Progress),
    mut save: impl FnMut(&Project) -> Result<()>,
) -> Result<Outcome> {
    ensure!(
        field(&p.prefs, "audit_stage") == "reports",
        "Potrzebne jest nowe okno pomiaru."
    );
    let last = if let Some(id) = p.prefs.get("audit_snapshot") {
        let id = id
            .parse::<Id>()
            .context("Nieprawidłowe powiązanie audytu.")?;
        p.snapshots.iter().find(|s| s.id == id).map(AsRef::as_ref)
    } else {
        p.latest()
    }
    .context("Brak zapisanej migawki.")?;
    let mut out = Outcome {
        snapshot: last.id,
        resumed_reports: true,
        ..Default::default()
    };
    finish(p, profile, ctl, progress, &mut save, &mut out)?;
    Ok(out)
}

// Private observations from a previous measurement belong to its own snapshot.
// Preserve references in tasks as neutral pointers to historical identifiers.
fn clear_prior_live(p: &mut Project) {
    let prior: Ids = p
        .data
        .sources
        .values()
        .filter(|s| s.kind == "PktMon")
        .map(|s| s.id)
        .collect();
    if prior.is_empty() {
        return;
    }
    let reg = p.reg();
    let referenced: Ids = reg
        .records
        .values()
        .filter(|r| !catalog::computed(&r.section))
        .flat_map(|r| r.refs.iter().copied())
        .chain(reg.assets.values().flat_map(|a| a.links.iter().copied()))
        .collect();
    reg.records.retain(|id, r| {
        if r.source.is_none_or(|key| !prior.contains(&key)) {
            return true;
        }
        if referenced.contains(id) {
            *r = Record {
                id: *id,
                section: "archived".into(),
                domain: "history".into(),
                data: fields([("name", "Pozycja wcześniejszej migawki")]),
                ..Default::default()
            };
            return true;
        }
        false
    });
    reg.sources.retain(|id, s| {
        if !prior.contains(id) {
            return true;
        }
        if referenced.contains(id) {
            *s = Source {
                id: *id,
                name: "Wcześniejsza migawka".into(),
                kind: "archived".into(),
                ..Default::default()
            };
            return true;
        }
        false
    });
}

/// Only labelled training adapters are replayed. A DEMO without a snapshot
/// can still be explored and edited, but has no observation to recompute.
pub fn training_available(p: &Project) -> bool {
    p.demo
        && p.latest()
            .is_some_and(|s| s.local.cards.iter().all(|c| c.name.ends_with(" DEMO")))
}

/// Re-evaluate the training observation at its original time. Never attach a
/// real workstation, live API or external file to the training run.
pub fn training(
    p: &mut Project,
    profile: &LocalProfile,
    ctl: &Control,
    progress: impl Fn(Progress),
    mut save: impl FnMut(&Project) -> Result<()>,
) -> Result<Outcome> {
    ensure!(
        training_available(p),
        "Wymagana zapisana obserwacja szkoleniowa DEMO."
    );
    let s = p.latest().context("Brak obserwacji DEMO.")?;
    let at = s.cutoff;
    let local = s.local.clone();
    if ctl.cancelled() {
        return Ok(Outcome::before_start());
    }
    progress(Progress::new(
        "Analiza źródeł i zakresu",
        0.3,
        p.data.sources.len(),
    ));
    let mut out = Outcome {
        snapshot: analyze(p, local, profile.profile, at, &[])?,
        ..Default::default()
    };
    set_plan(
        Arc::make_mut(p.snapshots.last_mut().context("Brak migawki DEMO.")?),
        profile,
    );
    checkpoint(p, "reports", &mut save, &mut out);
    finish(p, profile, ctl, progress, &mut save, &mut out)?;
    Ok(out)
}
