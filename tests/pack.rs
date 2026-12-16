use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signer, SigningKey};
use nexora::{
    audit::{rules, templates},
    domain::*,
    storage::{self, pack::*},
};
use std::sync::Arc;
fn payload() -> Payload {
    serde_json::from_str(include_str!("../fixtures/update.json")).unwrap()
}
fn sign(pack: &Payload, key: &SigningKey) -> Envelope {
    let bytes = serde_json::to_vec(pack).unwrap();
    let sig = key.sign(&[PREFIX, bytes.as_slice()].concat());
    Envelope {
        format: "nexora-pack/1".into(),
        key: STANDARD.encode(key.verifying_key().as_bytes()),
        body: STANDARD.encode(&bytes),
        signature: STANDARD.encode(sig.to_bytes()),
    }
}
fn raw(file: &Envelope) -> Arc<Vec<u8>> {
    Arc::new(serde_json::to_vec(file).unwrap())
}
#[test]
fn trust_and_integrity() {
    let p = Project::new("Site", "Test", "O&M");
    let key = SigningKey::from_bytes(&[33; 32]);
    let mut file = sign(&payload(), &key);
    let preview = inspect_pack(&p, raw(&file), &[]).unwrap();
    assert!(!preview.trusted);
    assert!(apply(&p, &preview, &[]).is_err());
    let keys = vec![file.key.clone()];
    let original = file.signature.clone();
    file.signature = STANDARD.encode([0; 64]);
    assert!(inspect_pack(&p, raw(&file), &keys).is_err());
    file.signature = original;
    file.body = STANDARD.encode(b"{}");
    assert!(inspect_pack(&p, raw(&file), &keys).is_err());
    let mut pack = payload();
    pack.entries[0]
        .fields
        .insert("script".into(), "data".into());
    assert!(inspect_pack(&p, raw(&sign(&pack, &key)), &keys).is_err());
    pack.entries[0].kind = "executable".into();
    assert!(validate_body(&pack).is_err());
    assert!(decode_key(&STANDARD.encode([0; 32])).is_err());
}
#[test]
fn review_revert_and_reopen() {
    let p = Project::new("Site", "Test", "O&M");
    let key = SigningKey::from_bytes(&[30; 32]);
    let file = sign(&payload(), &key);
    let keys = vec![file.key.clone()];
    let preview = inspect_pack(&p, raw(&file), &keys).unwrap();
    assert!(preview.trusted);
    let mut q = apply(&p, &preview, &keys).unwrap();
    assert_eq!(q.updates.len(), 1);
    assert_eq!(q.data.rows("catalog").count(), 1);
    assert_eq!(
        field_aliases(&q)["sensor_code"],
        ["Oznaczenie czujnika", "Sensor tag"]
    );
    let mut modified = q.clone();
    let tid = q.data.rows("translation").next().unwrap().id;
    modified
        .reg()
        .records
        .get_mut(&tid)
        .unwrap()
        .data
        .insert("pl".into(), "Lokalna podmiana".into());
    assert!(field_aliases(&modified).is_empty());
    assert_eq!(templates::items(&q.data, "pv").len(), 6);
    assert_eq!(label(&q.data, "sensor_code", true), "Sensor tag");
    assert_eq!(label(&q.data, "sensor_code", false), "Oznaczenie czujnika");
    let assessed = rules::assess(&q, now(), true);
    assert!(
        assessed
            .iter()
            .any(|r| r.get("id") == "DEMO.O01" && r.get("result") == "MANUAL_REVIEW")
    );
    assert!(inspect_pack(&q, raw(&file), &keys).is_err());
    q.snapshot(Profile::Full, Local::default(), now());
    let mut next = payload();
    next.version = 2;
    next.entries[2]
        .fields
        .insert("pl".into(), "Numer stacji".into());
    let different = sign(&next, &SigningKey::from_bytes(&[23; 32]));
    assert!(inspect_pack(&q, raw(&different), &keys).is_err());
    let up = inspect_pack(&q, raw(&sign(&next, &key)), &keys).unwrap();
    let mut r = apply(&q, &up, &keys).unwrap();
    assert_eq!(label(&r.data, "sensor_code", false), "Numer stacji");
    assert_eq!(field_aliases(&r)["sensor_code"][0], "Numer stacji");
    assert_eq!(
        label(&r.latest().unwrap().register, "sensor_code", false),
        "Oznaczenie czujnika"
    );
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("test.nexora");
    storage::save(
        &path,
        &r,
        &storage::Key::default(),
        None,
        storage::Purpose::Project,
    )
    .unwrap();
    r = storage::load(&path, "").unwrap().project;
    assert!(rollback(&r, r.updates[0].id, false).is_err());
    let idx = r.updates[1].id;
    let mut changed = r.data.rows("catalog").next().unwrap().clone();
    changed.data.insert("model".into(), "X-11".into());
    r.edit_record(changed).unwrap();
    assert!(rollback(&r, idx, false).is_err());
    let r = rollback(&r, idx, true).unwrap();
    assert_eq!(label(&r.data, "sensor_code", false), "Oznaczenie czujnika");
    let r = rollback(&r, r.updates[0].id, false).unwrap();
    assert_eq!(r.data, p.data);
    assert!(field_aliases(&r).is_empty());
    assert_eq!(templates::items(&r.data, "pv").len(), 5);
}

#[test]
fn stored_publication_binding_and_local_edits_survive_rollback() {
    let p = Project::new("Site", "Test", "O&M");
    let key = SigningKey::from_bytes(&[33; 32]);
    let input = sign(&payload(), &key);
    let keys = vec![input.key.clone()];
    let first = inspect_pack(&p, raw(&input), &keys).unwrap();
    let mut q = apply(&p, &first, &keys).unwrap();
    let one = q.updates[0].id;
    let item = q.data.rows("requirement").next().unwrap().id;
    let mut other = q.clone();
    other.updates[0].name = "Changed".into();
    assert!(storage::validate(&other, true).is_err());
    let mut other = q.clone();
    other.blobs.clear();
    assert!(storage::validate(&other, true).is_err());
    let mut other = q.clone();
    other.updates[0].installed.clear();
    assert!(storage::validate(&other, true).is_err());
    let mut other = q.clone();
    let unrelated = Record::new("task", "QA", fields([("name", "task")]));
    other.updates[0].before.insert(item, unrelated);
    assert!(storage::validate(&other, true).is_err());
    let mut v2 = payload();
    v2.version = 2;
    let upgrade = sign(&v2, &key);
    let staged = inspect_pack(&q, raw(&upgrade), &keys).unwrap();
    let mut r = q.data.records[&item].clone();
    r.approved = true;
    q.edit_record(r).unwrap();
    assert_eq!(rollback_review(&q, one).unwrap(), [item]);
    assert!(apply(&q, &staged, &keys).is_err());
    let staged = inspect_pack(&q, raw(&upgrade), &keys).unwrap();
    let r = apply(&q, &staged, &keys).unwrap();
    assert!(!r.data.records[&item].approved);
    let mut t = rollback(&r, r.updates[1].id, false).unwrap();
    assert!(t.data.records[&item].approved);
    assert_eq!(rollback_review(&t, one).unwrap(), [item]);
    let mut task = Record::new("task", "QA", fields([("name", "task")]));
    task.refs.insert(item);
    t.edit_record(task).unwrap();
    let y = rollback(&t, one, true).unwrap();
    assert_eq!(y.data.records[&item].section, "withdrawn");
    assert!(!y.data.records[&item].approved);
    let up = inspect_pack(&y, raw(&upgrade), &keys).unwrap();
    let z = apply(&y, &up, &keys).unwrap();
    assert_eq!(z.data.records[&item].section, "requirement");
    storage::validate(&z, true).unwrap();
}
