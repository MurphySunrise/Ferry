//! P5 item 13 through the core: an update, an activation or a removal that
//! cannot be saved changes nothing a restart would see differently; a
//! damaged index is reported in the status; a data directory of the
//! previous release opens as it is. Real cores in temporary directories.

use std::os::unix::fs::PermissionsExt;

use serde_json::json;

use super::testing::*;
use super::*;

const A: &str = "rules:\n  - MATCH,REJECT\n";
const A2: &str = "rules:\n  - DOMAIN,a.test,REJECT\n  - MATCH,REJECT\n";
const B: &str = "rules:\n  - DOMAIN,b.test,REJECT\n  - MATCH,REJECT\n";

/// Makes `path` impossible to replace (a directory with something in it
/// stands in its place); the returned function puts the file back.
fn jam(path: PathBuf) -> impl FnOnce() {
    let bytes = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    std::fs::write(path.join("x"), "x").unwrap();
    move || {
        std::fs::remove_dir_all(&path).unwrap();
        std::fs::write(&path, bytes).unwrap();
    }
}

fn saved_active(dir: &TempDir) -> Option<String> {
    let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.0.join("settings.json")).unwrap()).unwrap();
    doc["activeProfile"].as_str().map(str::to_string)
}

/// Starts a core on a directory a core already ran in (`start` would set
/// a new port and turn the automatic update off again, which is fine, but
/// it also rewrites the settings: here they are read as they are).
async fn restart(dir: &TempDir) -> Arc<Core> {
    Core::start(dir.0.clone(), LogBus::new(), None).await.unwrap()
}

/// The review's reproduction through the core: the subscription file is
/// written, the index is not. The update reports the failure; the running
/// configuration, the stored file and a restarted core all keep the old
/// version.
#[tokio::test]
async fn an_update_whose_index_cannot_be_saved_is_not_half_applied() {
    let dir = TempDir::new("p5-13-update");
    let core = start(&dir, json!({})).await;
    let sub = Subscription::new(A).await;
    let meta = core.import_profile(None, Some(sub.url.clone()), None).await.unwrap();
    assert_eq!(core.active_profile().as_deref(), Some(meta.id.as_str()));
    let runtime = core.dispatcher.runtime.load_full();

    sub.serve(200, A2);
    let unjam = jam(dir.0.join("profiles/index.json"));
    let err = core.update_profile(&meta.id).await.err().expect("the save failed");
    assert!(err.message().contains("没能保存"), "{}", err.message());
    assert_eq!(core.profiles.read(&meta.id).unwrap(), A, "the stored content");
    assert_eq!(core.profiles.get(&meta.id).unwrap().updated_at, meta.updated_at, "the entry");
    assert!(Arc::ptr_eq(&runtime, &core.dispatcher.runtime.load_full()), "the running configuration");
    unjam();
    core.shutdown().await;

    let core = restart(&dir).await;
    assert_eq!(core.profiles.read(&meta.id).unwrap(), A, "after a restart");
    assert!(core.profiles.recovered().is_empty(), "{:?}", core.profiles.recovered());
    assert_eq!(core.active_profile().as_deref(), Some(meta.id.as_str()));
    // And it can be updated once the disk takes it.
    core.update_profile(&meta.id).await.unwrap();
    assert_eq!(core.profiles.read(&meta.id).unwrap(), A2);
    core.shutdown().await;
}

/// Switching the active profile, and removing the active one, when the
/// settings cannot be saved: refused, and what runs is what a restart
/// would load.
#[tokio::test]
async fn activating_and_removing_are_saved_before_they_take_effect() {
    let dir = TempDir::new("p5-13-active");
    let core = start(&dir, json!({})).await;
    let a = core.import_profile(Some("A".into()), None, Some(A.into())).await.unwrap();
    let b = core.import_profile(Some("B".into()), None, Some(B.into())).await.unwrap();
    assert_eq!((core.active_profile(), saved_active(&dir)), (Some(a.id.clone()), Some(a.id.clone())));
    let runtime = core.dispatcher.runtime.load_full();

    let unjam = jam(dir.0.join("settings.json"));
    let err = core.activate_profile(&b.id).await.err().expect("the switch could not be saved");
    assert!(err.message().contains("设置没能保存"), "{}", err.message());
    assert_eq!(core.active_profile(), Some(a.id.clone()));
    assert!(Arc::ptr_eq(&runtime, &core.dispatcher.runtime.load_full()), "A still runs");

    let err = core.delete_profile(&a.id).await.err().expect("the removal could not be saved");
    assert!(err.message().contains("设置没能保存"), "{}", err.message());
    assert!(core.profiles.get(&a.id).is_some() && core.active_profile() == Some(a.id.clone()));
    unjam();
    assert_eq!(saved_active(&dir), Some(a.id.clone()));

    core.activate_profile(&b.id).await.unwrap();
    assert_eq!(saved_active(&dir), Some(b.id.clone()));
    core.delete_profile(&b.id).await.unwrap();
    assert_eq!((core.active_profile(), saved_active(&dir)), (None, None));
    assert!(core.profiles.get(&b.id).is_none() && !core.profiles.path(&b.id).exists());
    assert!(matches!(core.delete_profile(&b.id).await, Err(CoreError::NotFound(_))));
    core.shutdown().await;
}

/// A damaged index at startup: the subscriptions come back and the status
/// says what happened (`config.profilesRecovered`).
#[tokio::test]
async fn a_damaged_index_is_reported_in_the_status() {
    let dir = TempDir::new("p5-13-status");
    let core = start(&dir, json!({})).await;
    let a = core.import_profile(Some("A".into()), Some("https://a.test/s?token=1".into()), Some(A.into())).await.unwrap();
    core.shutdown().await;
    std::fs::write(dir.0.join("profiles/index.json"), "{ not json").unwrap();

    let core = restart(&dir).await;
    assert_eq!(core.active_profile(), Some(a.id.clone()));
    assert!(core.blocked().is_none(), "the active profile loads again");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = crate::api::router(core.clone());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let get = |path: &str| client.get(format!("{base}{path}")).bearer_auth(&core.secret).send();
    let status: serde_json::Value = serde_json::from_slice(&get("/ferry/status").await.unwrap().bytes().await.unwrap()).unwrap();
    let notes = status["config"]["profilesRecovered"].as_array().unwrap();
    assert!(notes.iter().any(|n| n.as_str().unwrap().contains("index.json")), "{notes:?}");
    let list: serde_json::Value = serde_json::from_slice(&get("/ferry/profiles").await.unwrap().bytes().await.unwrap()).unwrap();
    assert_eq!(list[0]["url"], json!("https://a.test/s?token=1"));
    assert!(list[0].get("fingerprint").is_none(), "store bookkeeping stays out of the API");
    server.abort();
    core.shutdown().await;
}

/// A data directory as the previous release leaves it (index readable by
/// everyone, no fingerprints, an active profile): the core starts with
/// the same profile and nothing to report; the files are made private.
#[tokio::test]
async fn a_data_directory_of_the_previous_release_opens_as_it_was() {
    let dir = TempDir::new("p5-13-old");
    let profiles = dir.0.join("profiles");
    std::fs::create_dir_all(&profiles).unwrap();
    let id = "0123456789ab";
    std::fs::write(
        profiles.join("index.json"),
        format!(r#"[{{"id":"{id}","name":"old","url":"https://o.test/s?token=1","updatedAt":"2026-12-01T00:00:00Z","nodeCount":0}}]"#),
    )
    .unwrap();
    std::fs::set_permissions(profiles.join("index.json"), std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::write(profiles.join(format!("{id}.yaml")), A).unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    std::fs::write(
        dir.0.join("settings.json"),
        json!({ "mixedPort": port, "autoUpdate": false, "activeProfile": id }).to_string(),
    )
    .unwrap();

    let core = restart(&dir).await;
    assert_eq!(core.active_profile().as_deref(), Some(id));
    assert!(core.blocked().is_none() && core.load_error().is_none());
    assert!(core.profiles.recovered().is_empty(), "{:?}", core.profiles.recovered());
    assert_eq!(core.profiles.list()[0].url.as_deref(), Some("https://o.test/s?token=1"));
    assert_eq!(std::fs::metadata(profiles.join("index.json")).unwrap().permissions().mode() & 0o777, 0o600);
    let mode = std::fs::metadata(&dir.0).unwrap().permissions().mode() & 0o777;
    assert_ne!(mode, 0o700, "a directory Ferry did not create is left as it is");
    core.shutdown().await;
}
