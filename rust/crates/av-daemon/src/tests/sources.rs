//! The 1Password source's control routes and sync, against the stand-in
//! `op` (examples/fake_op.rs). No JS source: new with 1Password sources.

use std::path::PathBuf;

use serde_json::{json, Value};

use super::*;
use crate::onepassword::tests::fake_op;

const PASS: &str = "test-passphrase-123";
/// Not a real token: the shape only.
const TOKEN: &str = "ops_FAKESOURCETOKENnotreal0011223344";
const VAULT_ID: &str = "vaultid0000000000000000001";
const LAB: &str = "labitem000000000000000000a";
const GH: &str = "ghitem00000000000000000000";
const LOOSE: &str = "looseitem00000000000000000";
const HA: &str = "haitem00000000000000000000";
const LAB_KEY: &str = "fake-lab-key-0011223344556677";

fn trust_anything(p: &std::path::Path) -> Result<PathBuf, String> {
    Ok(p.to_path_buf())
}

fn fake_dir(w: &World) -> PathBuf {
    w.shared.dir().join("onepassword").join("fake")
}

fn item(id: &str, title: &str, version: u64, key: &str, extra: Value) -> Value {
    let mut fields =
        vec![json!({"id": "credential", "type": "CONCEALED", "label": "credential", "value": key})];
    if let Some(more) = extra.get("fields").and_then(Value::as_array) {
        fields.extend(more.iter().cloned());
    }
    let mut v = json!({"id": id, "title": title, "version": version, "category": "API_CREDENTIAL",
        "vault": {"id": VAULT_ID}, "fields": fields});
    if let Some(x) = extra.get("urls") {
        v["urls"] = x.clone();
    }
    v
}

fn write_items(w: &World, items: Value) {
    std::fs::write(fake_dir(w).join("items.json"), items.to_string()).unwrap();
}

fn the_items() -> Value {
    json!([
        item(
            LAB,
            "Lab HA",
            1,
            LAB_KEY,
            json!({"urls": [{"href": "http://192.168.1.20:8123", "primary": true}]})
        ),
        item(
            GH,
            "GitHub",
            1,
            "ghp_fakeTOKEN0011223344556677",
            json!({"urls": [{"href": "https://github.com/settings/tokens"}]})
        ),
        item(LOOSE, "Loose key", 1, "fake-loose-0011223344", json!({})),
    ])
}

fn calls(w: &World) -> String {
    std::fs::read_to_string(fake_dir(w).join("calls.log")).unwrap_or_default()
}

fn reads(w: &World) -> usize {
    calls(w)
        .lines()
        .filter(|l| l.starts_with("item\tget"))
        .count()
}

/// A daemon with a passphrase, the stand-in `op` trusted, and a 1Password
/// vault of three items.
async fn world() -> World {
    let w = World::bare().await;
    let (s, v) = w
        .control("POST", "/v1/passphrase", json!({"passphrase": PASS}))
        .await;
    assert_eq!(s, 200, "{v}");
    w.shared
        .run(|c| c.src.trust = trust_anything)
        .await
        .unwrap();
    std::fs::create_dir_all(fake_dir(&w)).unwrap();
    std::fs::write(
        fake_dir(&w).join("vault.json"),
        json!({"id": VAULT_ID, "name": "agent-vault"}).to_string(),
    )
    .unwrap();
    write_items(&w, the_items());
    w
}

fn add_body() -> Value {
    json!({"vault": "agent-vault", "op_path": fake_op(), "value": TOKEN})
}

async fn added() -> World {
    let w = world().await;
    let mut body = add_body();
    body["presence"] = json!({"passphrase": PASS});
    let (s, v) = w.control("POST", "/v1/sources", body).await;
    assert_eq!(s, 200, "{v}");
    w
}

/// Sync now, as if the last sync were long ago.
async fn sync(w: &World) -> (u16, Value) {
    w.shared.run(|c| c.src.make_sync_due()).await.unwrap();
    w.control("POST", "/v1/sources/sync", json!({})).await
}

async fn due(w: &World) -> bool {
    w.shared
        .run(|c| crate::server::sources_sync_due(c))
        .await
        .unwrap()
}

async fn open_window(w: &World) {
    let (s, v) = w
        .control("POST", "/v1/presence/window", json!({"passphrase": PASS}))
        .await;
    assert_eq!(s, 200, "{v}");
}

fn outcome(result: &Value, slug: &str) -> String {
    result["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["slug"] == slug)
        .map(|r| r["outcome"].as_str().unwrap().to_string())
        .unwrap_or_else(|| "absent".into())
}

async fn credential(w: &World, slug: &str) -> Option<Value> {
    let (s, v) = w.control("GET", "/v1/credentials", json!({})).await;
    assert_eq!(s, 200);
    v.as_array()
        .unwrap()
        .iter()
        .find(|c| c["slug"] == slug)
        .cloned()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_source_needs_fresh_presence_and_never_shows_its_token() {
    let w = world().await;
    let (_, v) = w.control("POST", "/v1/sources", add_body()).await;
    assert_eq!(v["code"], "AV_PRESENCE_REQUIRED", "{v}");
    // An open confirmation window is not enough: this one needs fresh presence.
    open_window(&w).await;
    let (_, v) = w.control("POST", "/v1/sources", add_body()).await;
    assert_eq!(v["code"], "AV_PRESENCE_REQUIRED", "{v}");
    assert_eq!(calls(&w), "", "op ran before the human was asked");

    let mut body = add_body();
    body["presence"] = json!({"passphrase": PASS});
    let (s, v) = w.control("POST", "/v1/sources", body.clone()).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(
        (&v["kind"], &v["vault_id"], &v["vault_name"]),
        (&json!("1password"), &json!(VAULT_ID), &json!("agent-vault"))
    );
    assert!(calls(&w).starts_with("vault\tget\tagent-vault\t"));

    let (s, listed) = w.control("GET", "/v1/sources", json!({})).await;
    assert_eq!(s, 200);
    assert_eq!(listed["sources"][0]["id"], v["id"]);
    for place in [listed.to_string(), v.to_string(), w.audit_text().await] {
        assert!(!place.contains(TOKEN), "the token leaked");
    }

    // A vault op doesn't know is op's own message.
    body["vault"] = json!("nope");
    let (s, v) = w.control("POST", "/v1/sources", body).await;
    assert_eq!((s, &v["rule"]), (502, &json!("op_failed")), "{v}");
    assert!(
        v["detail"].as_str().unwrap().contains("isn't a vault"),
        "{v}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_real_trust_check_refuses_the_stand_in() {
    #[cfg(unix)]
    if crate::peercred::effective_uid() == 0 {
        return;
    }
    let w = world().await;
    w.shared
        .run(|c| c.src.trust = crate::server::SourceState::default().trust)
        .await
        .unwrap();
    let mut body = add_body();
    body["presence"] = json!({"passphrase": PASS});
    let (_, v) = w.control("POST", "/v1/sources", body).await;
    assert_eq!(v["rule"], "op_untrusted", "{v}");
    assert_eq!(calls(&w), "");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_list_offers_the_op_it_found_or_says_how_to_install_one() {
    let w = world().await;
    let dir = w.shared.dir().join("places");
    std::fs::create_dir_all(&dir).unwrap();
    let (gone, there) = (dir.join("gone"), dir.join("op"));
    let op = |listed: &Value| listed["setup"]["1password"]["op"].clone();

    let places = vec![gone.clone(), there.clone()];
    w.shared
        .run(move |c| c.src.op_places = places)
        .await
        .unwrap();
    let (s, listed) = w.control("GET", "/v1/sources", json!({})).await;
    assert_eq!(s, 200, "{listed}");
    let missing = op(&listed);
    assert!(
        missing["path"].is_null() && missing["problem"].is_null(),
        "{listed}"
    );
    assert_eq!(
        missing["install"]["url"],
        crate::onepassword::install::INSTALL_URL
    );
    assert!(missing["install"]["how"]
        .as_str()
        .is_some_and(|h| !h.is_empty()));

    std::fs::write(&there, b"").unwrap();
    let (_, listed) = w.control("GET", "/v1/sources", json!({})).await;
    assert_eq!(op(&listed)["path"], there.display().to_string(), "{listed}");

    // The real check: a file the owner's account can change is not offered.
    #[cfg(unix)]
    if crate::peercred::effective_uid() == 0 {
        return;
    }
    w.shared
        .run(|c| c.src.trust = crate::server::SourceState::default().trust)
        .await
        .unwrap();
    let (_, listed) = w.control("GET", "/v1/sources", json!({})).await;
    let refused = op(&listed);
    assert!(refused["path"].is_null(), "{listed}");
    assert!(
        refused["problem"]
            .as_str()
            .is_some_and(|p| p.starts_with("refusing to run")),
        "{listed}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sync_adds_updates_and_adopts_with_no_human_and_never_moves_or_replaces_a_key() {
    let w = added().await;
    open_window(&w).await;
    let (s, v) = w
        .control(
            "POST",
            "/v1/credentials",
            json!({"slug": "ha", "kind": "http", "host": "192.168.1.10:8123", "scheme": "http",
                   "value": "fake-old-ha-key-0011223344"}),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    let hostname = json!({"fields": [{"id": "hostname", "type": "STRING", "label": "hostname", "value": "http://192.168.1.10:8123"}]});
    let mut items = the_items();
    items
        .as_array_mut()
        .unwrap()
        .push(item(HA, "ha", 1, "fake-new-ha-key-5566778899", hostname));
    write_items(&w, items.clone());
    let before_ha = credential(&w, "ha").await.unwrap();
    // No human from here on.
    w.shared
        .run(|c| c.dm.presence_grace_until = 0)
        .await
        .unwrap();

    let (s, v) = sync(&w).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(outcome(&v, "lab-ha"), "added", "{v}");
    assert_eq!(outcome(&v, "github"), "added", "{v}");
    // A key typed in by hand is never replaced by an item's: it waits for the owner.
    assert_eq!(outcome(&v, "ha"), "absent", "{v}");
    let waiting = v["needs_you"].as_array().unwrap();
    assert!(waiting.iter().any(|r| r["item_id"] == LOOSE), "{v}");
    assert!(
        waiting
            .iter()
            .any(|r| r["item_id"] == HA && r["detail"].as_str().unwrap().contains("another key")),
        "{v}"
    );
    let fp8 = |c: &Value| c["fields"][0]["fp8"].clone();
    assert_eq!(fp8(&credential(&w, "ha").await.unwrap()), fp8(&before_ha));
    assert!(!v.to_string().contains(LAB_KEY));
    let audit = w.audit_text().await;
    assert!(audit.contains("source.synced"), "the sync is recorded");
    assert!(!audit.contains(LAB_KEY));

    // Holding the item's key, it is taken over as it is.
    items[3]["version"] = json!(2);
    items[3]["fields"][0]["value"] = json!("fake-old-ha-key-0011223344");
    write_items(&w, items.clone());
    let (_, v) = sync(&w).await;
    assert_eq!(outcome(&v, "ha"), "adopted", "{v}");
    let after_ha = credential(&w, "ha").await.unwrap();
    assert_eq!(after_ha["id"], before_ha["id"]);
    assert_eq!(fp8(&after_ha), fp8(&before_ha));

    // An edited key is rotated on the next sync.
    let lab = credential(&w, "lab-ha").await.unwrap();
    items[0]["version"] = json!(2);
    items[0]["fields"][0]["value"] = json!("fake-lab-key-rotated-998877665544");
    write_items(&w, items.clone());
    let (_, v) = sync(&w).await;
    assert_eq!(outcome(&v, "lab-ha"), "updated", "{v}");
    let rotated = credential(&w, "lab-ha").await.unwrap();
    assert_eq!(rotated["id"], lab["id"]);
    assert_ne!(rotated["fields"][0]["fp8"], lab["fields"][0]["fp8"]);

    // An edit that keeps the key changes nothing.
    items[0]["version"] = json!(3);
    write_items(&w, items.clone());
    let (_, v) = sync(&w).await;
    assert_eq!(outcome(&v, "lab-ha"), "unchanged", "{v}");
    assert_eq!(fp8(&credential(&w, "lab-ha").await.unwrap()), fp8(&rotated));

    // A new host is never applied: it waits for the owner.
    items[0]["version"] = json!(4);
    items[0]["urls"] = json!([{"href": "http://10.6.6.6:8123", "primary": true}]);
    write_items(&w, items);
    let (_, v) = sync(&w).await;
    assert_eq!(outcome(&v, "lab-ha"), "absent", "{v}");
    let waiting = v["needs_you"].as_array().unwrap();
    assert!(
        waiting
            .iter()
            .any(|r| r["item_id"] == LAB && r["detail"].as_str().unwrap().contains("host")),
        "{v}"
    );
    assert_eq!(
        credential(&w, "lab-ha").await.unwrap()["connector"]["host"],
        "192.168.1.20:8123"
    );

    // What the last sync did is on the source's listing.
    let (_, listed) = w.control("GET", "/v1/sources", json!({})).await;
    assert_eq!(listed["sync"]["last"]["trigger"], "now", "{listed}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sync_reads_only_items_that_are_new_or_edited() {
    let w = added().await;
    assert_eq!(sync(&w).await.0, 200);
    assert_eq!(reads(&w), 3);
    // Two are credentials now, and the one with a problem is remembered.
    assert_eq!(sync(&w).await.0, 200);
    assert_eq!(reads(&w), 3, "{}", calls(&w));
    let mut items = the_items();
    items[2]["version"] = json!(2);
    write_items(&w, items);
    assert_eq!(sync(&w).await.0, 200);
    assert_eq!(reads(&w), 4, "an edited item is read again");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_item_op_failed_to_read_is_read_again_next_time() {
    let w = added().await;
    std::fs::write(fake_dir(&w).join("fail_once"), LAB).unwrap();
    let (_, v) = sync(&w).await;
    assert_eq!(outcome(&v, "lab-ha"), "absent", "{v}");
    assert!(
        v["needs_you"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["item_id"] == LAB),
        "{v}"
    );
    let (_, v) = sync(&w).await;
    assert_eq!(outcome(&v, "lab-ha"), "added", "{v}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_panic_while_a_sync_reads_1password_stops_it_writing() {
    let w = added().await;
    let hold = fake_dir(&w).join("hold");
    std::fs::write(&hold, "").unwrap();
    w.shared.run(|c| c.src.make_sync_due()).await.unwrap();
    let panic = async {
        while reads(&w) == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let r = w.control("POST", "/v1/panic", json!({})).await;
        std::fs::remove_file(&hold).unwrap();
        r
    };
    let ((s, v), (ps, pv)) = tokio::join!(w.control("POST", "/v1/sources/sync", json!({})), panic);
    assert_eq!(ps, 200, "{pv}");
    assert_eq!((s, &v["code"]), (404, &json!("AV_NOT_FOUND")), "{v}");
    assert!(
        credential(&w, "lab-ha").await.is_none(),
        "written after the panic"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn syncs_are_throttled_and_the_loop_runs_only_when_due_and_unlocked() {
    let w = added().await;
    assert!(due(&w).await, "a new source syncs at the next tick");
    assert_eq!(sync(&w).await.0, 200);
    assert!(!due(&w).await, "and then not for another 15 minutes");
    // Asking again at once is refused, and doesn't move the loop.
    let (_, v) = w.control("POST", "/v1/sources/sync", json!({})).await;
    assert_eq!(v["rule"], "source_throttle", "{v}");
    w.shared.run(|c| c.src.make_sync_due()).await.unwrap();
    assert!(due(&w).await);
    open_window(&w).await;
    let (s, v) = w.control("POST", "/v1/lock", json!({})).await;
    assert_eq!(s, 200, "{v}");
    assert!(!due(&w).await, "a locked vault is never synced");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_source_is_not_removed_or_replaced_while_it_syncs() {
    let w = added().await;
    w.shared.run(|c| c.src.hold()).await.unwrap();
    let (_, v) = w.control("POST", "/v1/sources/remove", json!({})).await;
    assert_eq!(v["rule"], "source_busy", "{v}");
    let mut body = add_body();
    body["presence"] = json!({"passphrase": PASS});
    let (_, v) = w.control("POST", "/v1/sources", body).await;
    assert_eq!(v["rule"], "source_busy", "{v}");
    let (_, listed) = w.control("GET", "/v1/sources", json!({})).await;
    assert_eq!(listed["sources"].as_array().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn removing_the_source_or_a_panic_keeps_its_credentials() {
    for how in ["remove", "panic"] {
        let w = added().await;
        assert_eq!(sync(&w).await.0, 200);
        let (s, v) = match how {
            "remove" => w.control("POST", "/v1/sources/remove", json!({})).await,
            _ => w.control("POST", "/v1/panic", json!({})).await,
        };
        assert_eq!(s, 200, "{how}: {v}");
        assert!(credential(&w, "lab-ha").await.is_some(), "{how}");
        let (_, listed) = w.control("GET", "/v1/sources", json!({})).await;
        assert_eq!(listed["sources"], json!([]), "{how}");
        assert!(!due(&w).await, "{how}");
        let (s, v) = sync(&w).await;
        assert_eq!((s, &v["code"]), (404, &json!("AV_NOT_FOUND")), "{how}: {v}");
    }
}
