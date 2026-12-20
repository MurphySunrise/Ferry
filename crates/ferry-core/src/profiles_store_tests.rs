//! P5 item 13: the profile store saves as a transaction. After any failure
//! the store in memory and on disk agree and hold the last good state;
//! after a crash at any point, opening the store finds a consistent state
//! and leaves no stray files.

use super::*;

const V1: &str = "rules:\n  - MATCH,REJECT\n";
const V2: &str = "rules:\n  - MATCH,DIRECT\n";

fn scratch(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("ferry-store-{tag}-{}-{}", std::process::id(), uuid::Uuid::new_v4().simple()))
}

fn none() -> SubscriptionInfo {
    SubscriptionInfo::default()
}

/// Makes the next save of `index.json` fail the way a full disk or a
/// broken file system would, by putting a directory in its place, and
/// gives back a function that puts the file back as it was.
fn break_index(dir: &Path) -> impl FnOnce() {
    let index = dir.join("index.json");
    let bytes = std::fs::read(&index).unwrap();
    std::fs::remove_file(&index).unwrap();
    std::fs::create_dir(&index).unwrap();
    std::fs::write(index.join("x"), "x").unwrap();
    move || {
        std::fs::remove_dir_all(&index).unwrap();
        std::fs::write(&index, bytes).unwrap();
    }
}

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> =
        std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    names
}

/// The review's reproduction: the content file is written, saving the
/// index fails, the update reports an error. Afterwards (and after a
/// restart) the profile is what it was, in memory and on disk; the same for
/// adding and removing.
#[test]
fn a_failed_index_write_leaves_the_last_good_state() {
    let dir = scratch("index-fails");
    let store = ProfileStore::open(&dir).unwrap();
    let meta = store.add(None, Some("https://sub.test/s?token=secret".into()), V1, &none()).unwrap();
    let before = store.list();
    let files = names(&dir);

    // Update.
    let restore = break_index(&dir);
    assert!(store.replace(&meta.id, V2, &none()).is_err(), "the failure is reported");
    assert_eq!(store.list().iter().map(|m| (&m.updated_at, m.node_count)).collect::<Vec<_>>(),
        before.iter().map(|m| (&m.updated_at, m.node_count)).collect::<Vec<_>>(), "memory is unchanged");
    assert_eq!(store.read(&meta.id).unwrap(), V1, "the content is unchanged");
    restore();
    let reopened = ProfileStore::open(&dir).unwrap();
    assert_eq!(reopened.read(&meta.id).unwrap(), V1, "a restart reads the old content");
    assert_eq!(reopened.list().len(), 1);
    assert_eq!(names(&dir), files, "no file left behind");

    // Add.
    let restore = break_index(&dir);
    assert!(store.add(None, None, V2, &none()).is_err());
    assert_eq!(store.list().len(), 1, "memory has no entry for it");
    restore();
    assert_eq!(ProfileStore::open(&dir).unwrap().list().len(), 1);
    assert_eq!(names(&dir), files, "no file left behind");

    // Remove.
    let restore = break_index(&dir);
    assert!(store.remove(&meta.id).is_err());
    assert_eq!(store.list().len(), 1, "memory still has it");
    assert_eq!(store.read(&meta.id).unwrap(), V1);
    restore();
    assert_eq!(ProfileStore::open(&dir).unwrap().list().len(), 1);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A damaged index does not make the subscriptions disappear: it is kept
/// aside, the list comes back from the backup and the content files, and
/// opening says so.
#[test]
fn a_damaged_index_is_kept_aside_and_the_subscriptions_recovered() {
    let dir = scratch("damaged");
    let store = ProfileStore::open(&dir).unwrap();
    let a = store.add(Some("A".into()), Some("https://a.test/s?token=1".into()), V1, &none()).unwrap();
    let b = store.add(Some("B".into()), Some("https://b.test/s?token=2".into()), V2, &none()).unwrap();
    drop(store);
    std::fs::write(dir.join("index.json"), b"[{\"id\": \"trunc").unwrap();

    let reopened = ProfileStore::open(&dir).unwrap();
    let mut got: Vec<(String, Option<String>)> = reopened.list().into_iter().map(|m| (m.name, m.url)).collect();
    got.sort();
    assert_eq!(got, [("A".to_string(), a.url.clone()), ("B".to_string(), b.url.clone())], "names and addresses are back");
    assert_eq!(reopened.read(&a.id).unwrap(), V1);
    assert!(!reopened.recovered().is_empty(), "opening says what it repaired");
    let aside: Vec<String> = names(&dir).into_iter().filter(|n| n.starts_with("index.json.damaged")).collect();
    assert_eq!(aside.len(), 1, "the damaged file is kept: {:?}", names(&dir));
    assert_eq!(std::fs::read(dir.join(&aside[0])).unwrap(), b"[{\"id\": \"trunc");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The index carries subscription addresses with tokens: only the owner
/// can read it, nor the content files, and files left readable by an
/// older version are tightened on opening.
#[test]
fn the_store_is_private_to_its_owner() {
    let dir = scratch("private");
    let store = ProfileStore::open(&dir).unwrap();
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dir), 0o700, "a directory the store created");
    let meta = store.add(None, Some("https://sub.test/s?token=secret".into()), V1, &none()).unwrap();
    for name in names(&dir) {
        assert_eq!(mode(&dir.join(&name)), 0o600, "{name}");
    }
    std::fs::set_permissions(dir.join("index.json"), std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::set_permissions(store.path(&meta.id), std::fs::Permissions::from_mode(0o644)).unwrap();
    drop(store);
    ProfileStore::open(&dir).unwrap();
    assert_eq!(mode(&dir.join("index.json")), 0o600);
    assert_eq!(mode(&dir.join(format!("{}.yaml", meta.id))), 0o600);

    // A directory that was there before is left as it is.
    let theirs = scratch("theirs");
    std::fs::create_dir_all(&theirs).unwrap();
    std::fs::set_permissions(&theirs, std::fs::Permissions::from_mode(0o755)).unwrap();
    ProfileStore::open(&theirs).unwrap();
    assert_eq!(mode(&theirs), 0o755);
    std::fs::remove_dir_all(&dir).unwrap();
    std::fs::remove_dir_all(&theirs).unwrap();
}

// ----------------------------------------------------------------------
// Fault injection, step by step.

/// Everything a reader of the store sees: each entry and the content it
/// leads to (the profile's and the held update's).
fn snapshot(store: &ProfileStore) -> Vec<(serde_json::Value, Option<String>, Option<String>)> {
    store
        .list()
        .into_iter()
        .map(|meta| {
            let held = meta.held.is_some().then(|| store.held_content(&meta.id).ok()).flatten();
            (serde_json::to_value(&meta).unwrap(), store.read(&meta.id).ok(), held)
        })
        .collect()
}

/// After opening: only the index, its backup and the files the entries
/// refer to are there.
fn assert_no_strays(dir: &Path, store: &ProfileStore, what: &str) {
    let mut want = vec![INDEX.to_string(), INDEX_BACKUP.to_string()];
    for meta in store.list() {
        want.push(format!("{}.yaml", meta.id));
        if meta.held.is_some() {
            want.push(format!("{}.held.yaml", meta.id));
        }
    }
    want.sort();
    let mut have = names(dir);
    have.retain(|n| n != INDEX_BACKUP || want.contains(n));
    if !have.contains(&INDEX_BACKUP.to_string()) {
        want.retain(|n| n != INDEX_BACKUP);
    }
    assert_eq!(have, want, "{what}: files after reopening");
}

fn arm(store: &ProfileStore, at: usize, kind: io::ErrorKind) {
    *store.faults.lock() = Faults { at: Some(at), kind: Some(kind), ..Default::default() };
}

/// Disarms; whether the fault was hit.
fn disarm(store: &ProfileStore) -> bool {
    std::mem::take(&mut *store.faults.lock()).fired
}

type Op = fn(&ProfileStore, &str) -> Result<()>;

/// Each operation that changes the store, failed at every one of its
/// file-system steps in turn (disk full and permission denied, by turns):
/// (a) the operation reports the failure, unless the step came after the
/// commit; (b) memory and disk agree; (c) after a failure, memory and a
/// reopened store hold the state from before; (d) reopening leaves no
/// stray files.
#[test]
fn every_step_of_every_save_can_fail() {
    let ops: [(&str, bool, Op); 9] = [
        ("add", false, |s, _| s.add(Some("new".into()), Some("https://n.test/s?token=3".into()), V2, &none()).map(drop)),
        ("update", false, |s, id| s.replace(id, V2, &none()).map(drop)),
        ("update with accepted findings", false, |s, id| s.replace_accepting(id, V2, &none(), 1, &["a".into()]).map(drop)),
        ("update ending a hold", true, |s, id| s.replace(id, V2, &none()).map(drop)),
        ("hold", false, |s, id| s.hold(id, V2, &none(), 0, vec![]).map(drop)),
        ("hold over a hold", true, |s, id| s.hold(id, "rules:\n  - MATCH,PROXY\n", &none(), 0, vec![]).map(drop)),
        ("discard a hold", true, |s, id| s.discard_held(id, true).map(drop)),
        ("note a check", false, |s, id| s.note_checked(id, &none()).map(drop)),
        ("remove", true, |s, id| s.remove(id)),
    ];
    for (what, with_hold, op) in ops {
        let mut n = 1;
        loop {
            let kind = [io::ErrorKind::StorageFull, io::ErrorKind::PermissionDenied][n % 2];
            let dir = scratch("fault");
            let store = ProfileStore::open(&dir).unwrap();
            let id = store.add(Some("A".into()), Some("https://a.test/s?token=1".into()), V1, &none()).unwrap().id;
            if with_hold {
                store.hold(&id, "rules:\n  - DOMAIN,x.test,DIRECT\n", &none(), 0, vec![]).unwrap();
            }
            let good = snapshot(&store);
            arm(&store, n, kind);
            let result = op(&store, &id);
            if !disarm(&store) {
                assert!(result.is_ok(), "{what}: {result:?}");
                std::fs::remove_dir_all(&dir).unwrap();
                break;
            }
            let label = format!("{what}, step {n} failing ({kind:?})");
            let memory = snapshot(&store);
            // An error means nothing changed; success means the change
            // was committed (the step failed after the commit).
            match &result {
                Err(_) => assert_eq!(memory, good, "{label}: memory keeps the last good state"),
                Ok(()) => assert_ne!(memory, good, "{label}: reported as done, so it took effect"),
            }
            let reopened = ProfileStore::open(&dir).unwrap();
            assert_eq!(snapshot(&reopened), memory, "{label}: disk and memory agree ({result:?})");
            assert_no_strays(&dir, &reopened, &label);
            drop(store);
            std::fs::remove_dir_all(&dir).unwrap();
            n += 1;
        }
        assert!(n > 2, "{what}: the steps were reached ({n})");
    }
}

// ----------------------------------------------------------------------
// A crash between steps: the state it leaves, made by hand, then opened.

#[test]
fn opening_after_a_crash_finishes_or_undoes_what_was_left() {
    let dir = scratch("crash");
    let store = ProfileStore::open(&dir).unwrap();
    let a = store.add(Some("A".into()), Some("https://a.test/s?token=1".into()), V1, &none()).unwrap();
    let b = store.add(Some("B".into()), None, V1, &none()).unwrap();
    let index_v1 = std::fs::read(dir.join(INDEX)).unwrap();
    // An update of A committed: the index records V2, the file is V1 and
    // V2 waits in `.next`.
    store.replace(&a.id, V2, &none()).unwrap();
    let index_v2 = std::fs::read(dir.join(INDEX)).unwrap();
    drop(store);
    std::fs::write(dir.join(format!("{}.yaml", a.id)), V1).unwrap();
    std::fs::write(dir.join(format!("{}.yaml.next", a.id)), V2).unwrap();
    // A temporary file of a write that never finished, an add that never
    // reached its commit, and a held file no entry refers to.
    std::fs::write(dir.join(format!(".index.json.{}.tmp", uuid::Uuid::new_v4().simple())), "[").unwrap();
    std::fs::write(dir.join("0123456789ab.yaml.next"), V2).unwrap();
    std::fs::write(dir.join(format!("{}.held.yaml", b.id)), V2).unwrap();

    let store = ProfileStore::open(&dir).unwrap();
    assert_eq!(store.read(&a.id).unwrap(), V2, "the committed update is finished");
    assert_eq!(std::fs::read_to_string(dir.join(format!("{}.yaml", a.id))).unwrap(), V2);
    assert_eq!(store.list().len(), 2);
    assert!(store.recovered().is_empty(), "nothing the user has to know: {:?}", store.recovered());
    assert_no_strays(&dir, &store, "after a committed update");
    drop(store);

    // The same update, not committed: the index still records V1.
    std::fs::write(dir.join(INDEX), &index_v1).unwrap();
    std::fs::write(dir.join(format!("{}.yaml", a.id)), V1).unwrap();
    std::fs::write(dir.join(format!("{}.yaml.next", a.id)), V2).unwrap();
    let store = ProfileStore::open(&dir).unwrap();
    assert_eq!(store.read(&a.id).unwrap(), V1, "the uncommitted update is undone");
    assert_no_strays(&dir, &store, "after an uncommitted update");
    drop(store);

    // A removal committed and its files not removed yet.
    let after_remove = {
        let mut list: Vec<serde_json::Value> = serde_json::from_slice(&index_v2).unwrap();
        list.retain(|m| m["id"] != b.id.as_str());
        serde_json::to_vec(&list).unwrap()
    };
    std::fs::write(dir.join(INDEX), after_remove).unwrap();
    let store = ProfileStore::open(&dir).unwrap();
    assert_eq!(store.list().len(), 1);
    assert!(!dir.join(format!("{}.yaml", b.id)).exists(), "the removed profile's file goes");
    assert_no_strays(&dir, &store, "after a removal");

    // Content changed behind the store's back: kept (it is the only copy)
    // and reported.
    drop(store);
    std::fs::write(dir.join(format!("{}.yaml", a.id)), "rules:\n  - MATCH,PROXY\n").unwrap();
    let store = ProfileStore::open(&dir).unwrap();
    assert_eq!(store.read(&a.id).unwrap(), "rules:\n  - MATCH,PROXY\n");
    assert!(store.recovered().iter().any(|n| n.contains("不一致")), "{:?}", store.recovered());
    assert!(ProfileStore::open(&dir).unwrap().recovered().is_empty(), "reported once");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `index.json` gone (or unreadable) while the content files are there:
/// the backup gives names and addresses back; without a backup the files
/// become entries of their own.
#[test]
fn a_lost_index_comes_back_from_the_backup_or_the_files() {
    let dir = scratch("lost");
    let store = ProfileStore::open(&dir).unwrap();
    let a = store.add(Some("A".into()), Some("https://a.test/s?token=1".into()), V1, &none()).unwrap();
    // Added after the last backup could be written.
    let b = store.add(Some("B".into()), None, V2, &none()).unwrap();
    let backup_without_b = {
        let mut list: Vec<serde_json::Value> = serde_json::from_slice(&std::fs::read(dir.join(INDEX)).unwrap()).unwrap();
        list.retain(|m| m["id"] != b.id.as_str());
        serde_json::to_vec(&list).unwrap()
    };
    drop(store);
    std::fs::write(dir.join(INDEX_BACKUP), backup_without_b).unwrap();
    std::fs::remove_file(dir.join(INDEX)).unwrap();

    let store = ProfileStore::open(&dir).unwrap();
    let got: Vec<(String, Option<String>)> = store.list().into_iter().map(|m| (m.id, m.url)).collect();
    assert_eq!(got, [(a.id.clone(), a.url.clone()), (b.id.clone(), None)]);
    assert_eq!(store.get(&b.id).unwrap().name, format!("恢复的订阅 {}", b.id));
    assert_eq!(store.read(&b.id).unwrap(), V2);
    assert!(store.recovered().len() >= 2, "{:?}", store.recovered());
    assert!(dir.join(INDEX).exists(), "the list is saved again");
    drop(store);

    // No backup either.
    std::fs::remove_file(dir.join(INDEX)).unwrap();
    std::fs::remove_file(dir.join(INDEX_BACKUP)).unwrap();
    let store = ProfileStore::open(&dir).unwrap();
    assert_eq!(store.list().len(), 2);
    assert!(store.recovered().iter().any(|n| n.contains("没有可用的备份")), "{:?}", store.recovered());

    // Unreadable (permission denied) counts as damaged.
    drop(store);
    std::fs::set_permissions(dir.join(INDEX), std::fs::Permissions::from_mode(0o000)).unwrap();
    let store = ProfileStore::open(&dir).unwrap();
    assert_eq!(store.list().len(), 2);
    assert!(names(&dir).iter().any(|n| n.starts_with("index.json.damaged")));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A store laid out by the release before P5-13 (index without
/// fingerprints, readable by everyone; an update held by item 02) opens
/// unchanged, with nothing to report, and is only made private.
#[test]
fn a_store_from_the_previous_release_opens_unchanged() {
    let dir = scratch("old");
    std::fs::create_dir_all(&dir).unwrap();
    let (a, b) = ("0a1b2c3d4e5f", "abcdef012345");
    let held = fingerprint(V2);
    let index = format!(
        r#"[
  {{"id":"{a}","name":"A","url":"https://a.test/s?token=1","updatedAt":"2026-12-01T00:00:00Z","nodeCount":3,
    "held":{{"at":"2026-12-02T00:00:00Z","nodeCount":0,"fingerprint":"{held}","reasons":[{{"message":"why"}}]}},
    "checkedAt":"2026-12-02T00:00:00Z","accepted":["x"]}},
  {{"id":"{b}","name":"B","url":null,"updatedAt":"2026-12-01T00:00:00Z","nodeCount":0}}
]"#
    );
    std::fs::write(dir.join(INDEX), &index).unwrap();
    std::fs::set_permissions(dir.join(INDEX), std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::write(dir.join(format!("{a}.yaml")), V1).unwrap();
    std::fs::write(dir.join(format!("{a}.held.yaml")), V2).unwrap();
    std::fs::write(dir.join(format!("{b}.yaml")), V2).unwrap();

    let store = ProfileStore::open(&dir).unwrap();
    assert!(store.recovered().is_empty(), "{:?}", store.recovered());
    assert_eq!(std::fs::read_to_string(dir.join(INDEX)).unwrap(), index, "the index is not rewritten");
    let first = store.get(a).unwrap();
    assert_eq!((first.name.as_str(), first.node_count, first.accepted.as_slice()), ("A", 3, ["x".to_string()].as_slice()));
    assert_eq!((store.read(a).unwrap(), store.held_content(a).unwrap()), (V1.to_string(), V2.to_string()));
    assert_eq!(store.read(b).unwrap(), V2);
    assert!(first.fingerprint.is_none());
    assert_eq!(std::fs::metadata(dir.join(INDEX)).unwrap().permissions().mode() & 0o777, 0o600);
    // The first save writes the new format; it still reads.
    store.replace(b, V1, &none()).unwrap();
    assert_eq!(ProfileStore::open(&dir).unwrap().read(b).unwrap(), V1);
    std::fs::remove_dir_all(&dir).unwrap();
}
