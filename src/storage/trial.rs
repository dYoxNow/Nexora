//! Synthetic, opt-in acceptance tests in a fresh directory. Only the test
//! process can be paused at commit. A deadline rolls it back if left alone.
use super::{
    session::Session,
    settings::{LocalProfile, SavePlan},
    *,
};
use crate::batch::write_new;
use serde_json::json;
use std::os::windows::fs::OpenOptionsExt;

use std::io::IsTerminal;

fn test_phrase(encrypted: bool) -> Result<Zeroizing<[u8; 64]>> {
    let mut buffer = Zeroizing::new([0; 64]);
    if encrypted {
        let input = std::io::stdin();
        ensure!(
            !input.is_terminal(),
            "Uruchom test za pomocą skryptu odbiorowego."
        );
        input
            .lock()
            .read_exact(&mut *buffer)
            .context("Brak losowej wartości kontrolnej testu.")?;
        ensure!(
            buffer
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')),
            "Nieprawidłowy format danych testowych."
        );
    }
    Ok(buffer)
}
const SENTINEL: &str = "KONTROLA-PRYWATNA-7D83";
const ATTEMPT: &str = "PRZERWANA-ZMIANA-2ED4";
const INPUT: &str = "Test awarii.nexora";
const COUNT: usize = 768;

fn plan(dir: &Path) -> SavePlan {
    SavePlan {
        folder: Some(dir.join("Dane ąß€ przykład №1")),
        recovery: 2,
        ..SavePlan::default()
    }
}
fn trial_project(n: usize) -> Project {
    let mut p = Project::new(SENTINEL, "Odzyskiwanie DEMO", "DEMO");
    p.demo = true;
    for i in 0..n {
        let mut a = Asset::new("ot", &format!("DEMO-{:04}", i + 1), "meter");
        a.data
            .insert("note".into(), format!("{SENTINEL}|{}", "b".repeat(3680)));
        p.reg().assets.insert(a.id, a);
    }
    p.touch();
    p
}
pub(crate) fn run(case: &str, root: &Path) -> Result<()> {
    let dir = std::path::absolute(root)?;
    ensure!(
        dir.is_dir() && dir.read_dir()?.next().is_none(),
        "Wymagany pusty folder."
    );
    let phrase = test_phrase(case != "write")?;
    let pass = std::str::from_utf8(&phrase[..])?;
    let result = match case {
        "write" | "write-secure" => return write_interrupted(&dir, case == "write-secure", pass),
        "lock" => file_lock(&dir, pass)?,
        "capacity" => capacity(&dir, pass)?,
        "integrity" => corruption(&dir, pass)?,
        _ => bail!("Nieznany przypadek zapisu."),
    };
    write_new(
        &dir.join("result.json"),
        serde_json::to_vec_pretty(&result)?,
    )
}
fn write_interrupted(dir: &Path, protected: bool, pass: &str) -> Result<()> {
    let mut p = trial_project(COUNT);
    let key = if protected {
        Key::create(pass)?
    } else {
        Key::default()
    };
    let file = dir.join(INPUT);
    let baseline = save(&file, &p, &key, None, Purpose::Project)?;
    let checked = load_key(&file, key.clone())?;
    ensure!(
        checked.project == p,
        "Niezgodność danych przed przerwaniem."
    );
    write_new(
        &dir.join("baseline.json"),
        serde_json::to_vec_pretty(&json!({
            "assets":COUNT,"protected":protected,"model":hash(serde_json::to_vec(&p)?),
            "revision":p.revision,"bytes":baseline.bytes,"file":hash(fs::read(&file)?)
        }))?,
    )?;
    for a in p.reg().assets.values_mut() {
        a.data
            .insert("note".into(), format!("{ATTEMPT}|{}", "k".repeat(3680)));
        a.rev += 1;
    }
    p.touch();
    validate(&p, false)?;
    let mut db = connect(&file, true)?;
    db.execute_batch("PRAGMA cache_size=-128;PRAGMA cache_spill=1;")?;
    let ready = dir.join("before-commit");
    db.commit_hook(Some(move || {
        if write_new(&ready, b"DEMO").is_ok() {
            std::thread::park_timeout(Duration::from_secs(30));
        }
        true // Never commit this interrupted test even if the caller disappears.
    }))?;
    let _ = store_db(
        &mut db,
        &p,
        &key,
        Some(baseline.revision),
        Purpose::Project,
        Some(&baseline.seal),
    );
    bail!("Nie przerwano procesu w oknie testowym.")
}
pub(crate) fn verify_recovery(source: &Path, out: &Path) -> Result<()> {
    let dir = std::path::absolute(out)?;
    let input = std::path::absolute(source)?;
    ensure!(
        !system::is_remote(&input) && input.is_dir(),
        "Wymagane dane DEMO."
    );
    let file = input.join(INPUT);
    let m = crate::sources::bounded_read(&input.join("baseline.json"), 2048)?;
    let baseline: serde_json::Value = serde_json::from_slice(&m)?;
    ensure!(
        recover::check_companions(&file)?,
        "Brak dziennika wymagającego odzyskania."
    );
    let meta = fs::symlink_metadata(&file)?;
    ensure!(
        meta.is_file() && !meta.is_symlink() && meta.len() <= 96 * 1024 * 1024,
        "Błędny rozmiar danych DEMO."
    );
    let before = hash(fs::read(&file)?);
    ensure!(
        baseline["file"] != before,
        "Do bazy nie zapisano jeszcze stron nowej transakcji."
    );
    let header = inspect(&file)?;
    ensure!(
        baseline["protected"] == header.encrypted,
        "Niezgodna ochrona pliku."
    );
    let phrase = test_phrase(header.encrypted)?;
    let pass = if header.encrypted {
        std::str::from_utf8(&phrase[..])?
    } else {
        ""
    };
    let value = load(&file, pass)?;
    let p = &value.project;
    let digest = hash(serde_json::to_vec(p)?);
    ensure!(
        p.demo
            && p.name == SENTINEL
            && p.data.assets.len() == COUNT
            && value.recovered
            && baseline["model"] == digest
            && baseline["revision"] == p.revision,
        "Nie odzyskano dokładnie zatwierdzonego projektu."
    );
    if header.encrypted {
        let mut changed = Zeroizing::new(*phrase);
        changed[0] = if changed[0] == b'0' { b'1' } else { b'0' };
        let other = std::str::from_utf8(&changed[..])?;
        ensure!(load(&file, other).is_err(), "Błędne hasło otworzyło kopię.");
    }
    let app = Session::open(&dir.join("Machine"), plan(&dir), &file, pass, false)?;
    ensure!(
        app.file.path != file
            && app.file.path.starts_with(&dir)
            && app.file.error.is_empty()
            && *app.data == *p
            && app.file.key.protected() == header.encrypted
            && !app.file.warning.is_empty(),
        "Nie utworzono odrębnej odzyskanej wersji."
    );
    let reopen = load(&app.file.path, pass)?;
    ensure!(
        !reopen.recovered
            && reopen.project == *p
            && before == hash(fs::read(&file)?)
            && recover::check_companions(&file)?,
        "Zmiana źródła lub niezgodność po ponownym otwarciu."
    );
    write_new(
        &dir.join("result.json"),
        serde_json::to_vec_pretty(&json!({
            "rows":COUNT,"project_model":digest,"source_after_kill":before,"revision":app.data.revision,
            "protected":header.encrypted,"fresh_open":true,"recovered_from_journal":true
        }))?,
    )
}
fn capacity(dir: &Path, pass: &str) -> Result<serde_json::Value> {
    let f = dir.join("Limit.nexora");
    let mut p = trial_project(4);
    let prev = p.clone();
    let k = Key::create(pass)?;
    let saved = save(&f, &p, &k, None, Purpose::Project)?;
    let mut db = connect(&f, true)?;
    let pages: i64 = db.query_row("PRAGMA page_count", [], |r| r.get(0))?;
    let maximum: i64 = db.query_row(&format!("PRAGMA max_page_count={pages}"), [], |r| r.get(0))?;
    ensure!(maximum == pages, "Nie można ograniczyć bazy testowej.");
    p.put_blob(vec![0xb3; 2 * 1024 * 1024]);
    p.touch();
    let e = store_db(
        &mut db,
        &p,
        &k,
        Some(saved.revision),
        Purpose::Project,
        Some(&saved.seal),
    )
    .err()
    .context("Przekroczono limit bez błędu.")?;
    let code = e
        .downcast_ref::<rusqlite::Error>()
        .and_then(|e| e.sqlite_error())
        .map(|e| e.extended_code.get());
    ensure!(
        code == Some(rusqlite::ffi::SQLITE_FULL),
        "Nie uzyskano SQLITE_FULL."
    );
    drop(db);
    ensure!(
        load(&f, pass)?.project == prev,
        "Przekroczenie limitu zmieniło poprzednią transakcję."
    );
    let backup = settings::recovery(&dir.join("Machine"), &p, &k)?;
    ensure!(
        load(&backup, pass)?.project == p,
        "Niespójna kopia awaryjna."
    );
    save(&f, &p, &k, Some(saved.revision), Purpose::Project)?;
    ensure!(load(&f, pass)?.project == p, "Błąd ponownego zapisu.");
    Ok(
        json!({"event":"SQLITE_FULL","sqlite_code":code,"page_limit":pages,"old":prev.revision,"recovered":p.revision,"retried":p.revision}),
    )
}
fn file_lock(dir: &Path, pass: &str) -> Result<serde_json::Value> {
    let p = trial_project(3);
    let base = dir.join("Machine");
    let mut s = Session::create(
        &base,
        plan(dir),
        p.clone(),
        Key::create(pass)?,
        LocalProfile::default(),
    )?;
    ensure!(s.file.error.is_empty(), "Nie utworzono pliku.");
    let lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&s.file.path)?;
    Arc::make_mut(&mut s.data).edit_asset(Asset::new("x", "Nowy", "plc"))?;
    ensure!(
        s.file.flush(&s.data, true).is_err() && s.file.pending(&s.data) && !s.file.error.is_empty(),
        "Powiadomienie o zablokowanym pliku nie zadziałało."
    );
    let alt = s.file.recovery.clone().context("Brak kopii awaryjnej.")?;
    ensure!(
        load(&alt, pass)?.project == *s.data && settings::recent(&base, "", 0)?.1[0].recovery,
        "Brak najnowszej wersji w odzyskiwaniu."
    );
    drop(lock);
    ensure!(load(&s.file.path, pass)?.project == p, "Nadpisano blokadę.");
    s.file.flush(&s.data, true)?;
    ensure!(
        !s.file.pending(&s.data)
            && load(&s.file.path, pass)?.project == *s.data
            && settings::recent(&base, "", 0)?
                .1
                .iter()
                .all(|v| !v.recovery),
        "Błąd ponownego zapisu."
    );
    Ok(
        json!({"event":"exclusive_windows_handle","old":p.revision,"recovered":s.data.revision,"retried":s.file.committed}),
    )
}
fn corruption(dir: &Path, pass: &str) -> Result<serde_json::Value> {
    let f = dir.join("Uszkodzony.nexora");
    let mut p = trial_project(4);
    let k = Key::create(pass)?;
    let blob = p.put_blob(vec![0x73; 16384]);
    let v = save(&f, &p, &k, None, Purpose::Project)?;
    let clean = dir.join("Kopia.nexora");
    backup(&f, &clean)?;
    let db = connect(&f, true)?;
    ensure!(
        db.execute(
            "UPDATE item SET body=zeroblob(length(body)) WHERE k=?1",
            [index(&k, "blob", &blob)?]
        )? == 1,
        "Brak danych do próby."
    );
    drop(db);
    let before = hash(fs::read(&f)?);
    ensure!(load(&f, pass).is_err(), "Przyjęto uszkodzone dane.");
    let original = load(&clean, pass)?.project;
    ensure!(original == p, "Błędna kopia.");
    p.name = "Następna rewizja DEMO".into();
    p.touch();
    ensure!(
        save(&f, &p, &k, Some(v.revision), Purpose::Project).is_err()
            && before == hash(fs::read(&f)?),
        "Uszkodzony, niezmieniany blok przeszedł do następnej rewizji."
    );
    let alt = settings::recovery(&dir.join("Machine"), &p, &k)?;
    ensure!(
        load(&alt, pass)?.project == p,
        "Nie można zachować danych z pamięci."
    );
    Ok(
        json!({"event":"blob_changed","load_rejected":true,"save_rejected":true,"verified_copy":original.revision,"recovery":p.revision}),
    )
}
