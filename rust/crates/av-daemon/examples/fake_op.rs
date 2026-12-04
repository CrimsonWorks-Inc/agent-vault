//! A stand-in for the 1Password CLI, for the 1Password source's tests only.
//! It is an example so `cargo test` builds it and a release build never
//! does; nothing ships it. No JS source: new with 1Password sources.
//!
//! It answers from JSON in `$OP_CONFIG_DIR/fake/` (`vault.json`, and
//! `items.json`, an array of full items), appends each call's arguments to
//! `fake/calls.log` (tab-separated, one call a line), and refuses to run
//! without `OP_SERVICE_ACCOUNT_TOKEN`, as a real service-account run would.
//! Test-only verbs: `__env` (print the environment as JSON), `__sleep`,
//! `__flood` (print 5 MiB), `__noisy` (1 MiB on stderr, then JSON, exit 0)
//! and `__fail` (fail, echoing the token). Files in `fake/` steer `item
//! get`: `hold` (wait until it is gone) and `fail_once` (an item id).

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use serde_json::{json, Map, Value};

fn fail(msg: &str) -> ExitCode {
    eprintln!("[ERROR] 2026/11/30 10:00:00 {msg}");
    ExitCode::from(1)
}

fn read(dir: &std::path::Path, name: &str) -> Value {
    std::fs::read_to_string(dir.join(name))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or(Value::Null)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(config) = std::env::var_os("OP_CONFIG_DIR") else {
        return fail("no OP_CONFIG_DIR");
    };
    let dir = PathBuf::from(config).join("fake");
    if let Ok(mut log) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("calls.log"))
    {
        let _ = writeln!(log, "{}", args.join("\t"));
    }
    let token = std::env::var("OP_SERVICE_ACCOUNT_TOKEN").unwrap_or_default();
    if token.is_empty() {
        return fail("no service account token");
    }
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let vault = read(&dir, "vault.json");
    let vault_id = vault["id"].as_str().unwrap_or("");
    let items = read(&dir, "items.json");
    let items = items.as_array().cloned().unwrap_or_default();
    match a.as_slice() {
        ["__env"] => {
            let env: Map<String, Value> = std::env::vars()
                .map(|(k, v)| (k, Value::String(v)))
                .collect();
            println!("{}", Value::Object(env));
        }
        ["__sleep"] => std::thread::sleep(std::time::Duration::from_secs(120)),
        ["__flood"] => {
            let line = "x".repeat(1024);
            let mut out = std::io::stdout().lock();
            for _ in 0..5 * 1024 {
                if writeln!(out, "{line}").is_err() {
                    break;
                }
            }
        }
        ["__noisy"] => {
            let line = "w".repeat(1023);
            let mut err = std::io::stderr().lock();
            for _ in 0..1024 {
                let _ = writeln!(err, "{line}");
            }
            println!("{}", json!({"ok": true}));
        }
        ["__fail"] => return fail(&format!("you are not signed in {token}\nsecond line")),
        ["vault", "get", v, "--format", "json"] => {
            if *v != vault_id && Some(*v) != vault["name"].as_str() {
                return fail(&format!("\"{v}\" isn't a vault in this account"));
            }
            println!("{vault}");
        }
        ["item", "list", "--vault", v, "--format", "json"] => {
            if *v != vault_id {
                return fail(&format!("\"{v}\" isn't a vault in this account"));
            }
            let list: Vec<Value> = items
                .iter()
                .map(|i| {
                    json!({
                        "id": i["id"], "title": i["title"], "version": i["version"],
                        "tags": i.get("tags").cloned().unwrap_or(json!([])),
                        "vault": {"id": vault_id}, "category": i["category"],
                    })
                })
                .collect();
            println!("{}", Value::Array(list));
        }
        ["item", "get", id, "--vault", v, "--format", "json"] => {
            if *v != vault_id {
                return fail(&format!("\"{v}\" isn't a vault in this account"));
            }
            // `fake/hold` holds every read until a test removes it (20 s at most).
            for _ in 0..1000 {
                if !dir.join("hold").exists() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            // `fake/fail_once` names an item whose next read fails.
            let once = dir.join("fail_once");
            if std::fs::read_to_string(&once).is_ok_and(|s| s.trim() == *id) {
                let _ = std::fs::remove_file(&once);
                return fail("Too many requests. Try again later.");
            }
            match items.iter().find(|i| i["id"] == *id) {
                Some(i) => println!("{i}"),
                None => return fail(&format!("\"{id}\" isn't an item in the \"{v}\" vault")),
            }
        }
        _ => return fail(&format!("unknown command {a:?}")),
    }
    ExitCode::SUCCESS
}
