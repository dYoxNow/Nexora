use super::Store;
use crate::baseline::{Baseline, Expected};
use anyhow::{Result, ensure};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use uuid::Uuid;

pub(super) const TABLES:&str="
CREATE TABLE IF NOT EXISTS baseline(
 id TEXT PRIMARY KEY, created INTEGER NOT NULL, plan_json TEXT NOT NULL, note TEXT NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS baseline_host(
 baseline_id TEXT NOT NULL REFERENCES baseline(id), host_id TEXT NOT NULL REFERENCES host(id),
 identity_json TEXT NOT NULL, expected_ports TEXT NOT NULL, expected_firmware TEXT NOT NULL, note TEXT NOT NULL,
 PRIMARY KEY(baseline_id,host_id)
) STRICT;";

impl Store {
    pub fn save_baseline(&mut self, b: &Baseline, previous: Option<Uuid>) -> Result<()> {
        self.ensure_writable()?;
        ensure!(!b.id.is_nil(), "Brak identyfikatora wzorca.");
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(TABLES)?;
        let current: Option<String> = tx
            .query_row(
                "SELECT id FROM baseline ORDER BY rowid DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        ensure!(
            current == previous.map(|id| id.to_string()),
            "Wzorzec zmieniono w innym oknie. Otwórz projekt ponownie."
        );
        let key = b.id.to_string();
        tx.execute(
            "INSERT INTO baseline(id,created,plan_json,note) VALUES (?1,?2,?3,?4)",
            params![key, b.created, serde_json::to_string(&b.plan)?, b.note],
        )?;
        {
            let mut add=tx.prepare("INSERT INTO baseline_host(baseline_id,host_id,identity_json,expected_ports,expected_firmware,note) VALUES (?1,?2,?3,?4,?5,'')")?;
            for (id, h) in &b.hosts {
                add.execute(params![
                    key,
                    id.to_string(),
                    serde_json::to_string(&(&h.ips, &h.mac, &h.name, h.class))?,
                    serde_json::to_string(&h.ports)?,
                    h.firmware
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// The newest commit is the sole active version, even if the clock changed.
    pub fn baselines(&self) -> Result<Vec<Baseline>> {
        let tx = self.db.unchecked_transaction()?;
        let mut versions = vec![];
        let found: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='baseline')",
            [],
            |r| r.get(0),
        )?;
        if found {
            let mut all =
                tx.prepare("SELECT id,created,plan_json,note FROM baseline ORDER BY rowid")?;
            let mut data=tx.prepare("SELECT host_id,identity_json,expected_ports,expected_firmware FROM baseline_host WHERE baseline_id=?1")?;
            let mut list = all.query([])?;
            while let Some(row) = list.next()? {
                let key: String = row.get(0)?;
                let mut b = Baseline {
                    id: key.parse()?,
                    created: row.get(1)?,
                    plan: serde_json::from_str(&row.get::<_, String>(2)?)?,
                    note: row.get(3)?,
                    hosts: Default::default(),
                };
                let mut items = data.query([key])?;
                while let Some(h) = items.next()? {
                    let (ips, mac, name, class) = serde_json::from_str(&h.get::<_, String>(1)?)?;
                    b.hosts.insert(
                        h.get::<_, String>(0)?.parse()?,
                        Expected {
                            ips,
                            mac,
                            name,
                            class,
                            ports: serde_json::from_str(&h.get::<_, String>(2)?)?,
                            firmware: h.get(3)?,
                        },
                    );
                }
                versions.push(b);
            }
        }
        tx.commit()?;
        Ok(versions)
    }
}

#[test]
fn versioning_and_partial_acceptance() -> Result<()> {
    use crate::{classify::Review, model::*, reports::offline::Report};
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("site.nexora");
    let mut store = Store::create(&path, "Site")?;
    let id = Uuid::new_v4();
    let mut s = Scan::new(1, ScanStatus::Complete);
    s.ranges.push("192.0.2.0/24".into());
    s.flags.insert("snmp_community_private".into(), true);
    for (key, value) in [
        (ObservationKey::Ip, "192.0.2.1"),
        (ObservationKey::Firmware, "1"),
    ] {
        s.observations.push(Observation {
            host_id: id,
            key,
            value: value.into(),
            source: Source::Table,
            at: 1,
        });
    }
    s.services.push(Service {
        host_id: id,
        proto: "tcp".into(),
        port: 80,
        state: PortState::Open,
        at: 1,
        banner: String::new(),
        name: "HTTP".into(),
    });
    let r = Review::new(s.clone(), &[]);
    store.save_scan(&s, &r.hosts)?;
    assert!(Baseline::from_review(&r, &[id].into(), "".into()).is_err());
    let first = Baseline::from_review(&r, &Default::default(), "v1".into())?;
    assert!(!serde_json::to_string(&first.plan)?.contains("private"));
    store.save_baseline(&first, None)?;
    let mut outside = Scan::new(2, ScanStatus::Complete);
    outside.ranges.push("192.0.2.128/25".into());
    let d = first.compare(&Review::new(outside, &[]))?;
    assert!(d.unchecked.contains(&id) && d.missing.is_empty());
    s.services[0].state = PortState::Closed;
    s.observations[1].value = "2".into();
    let now = Review::new(s, &[]);
    let v2 = first.accept(&now, id, "Firmware", "Aktualizacja".into())?;
    assert_eq!(v2.compare(&now)?.changed[&id][0].field, "tcp/80");
    assert!(store.save_baseline(&v2, None).is_err());
    store.save_baseline(&v2, Some(first.id))?;
    let mut incomplete = now.clone();
    incomplete.scan.services.clear();
    let mut partial = Report::network("", "", &incomplete);
    first.append_report(&mut partial, &incomplete)?;
    let rows = &partial.sections.last().unwrap().rows;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0][1], "Nie sprawdzono");
    assert_eq!(rows[1][1], "Zmieniony");
    let mut report = Report::network("", "", &now);
    v2.append_report(&mut report, &now)?;
    assert!(report.sections.last().unwrap().title.contains("wzorca"));
    drop(store);
    assert_eq!(Store::open(&path)?.baselines()?, [first, v2]);
    Ok(())
}
