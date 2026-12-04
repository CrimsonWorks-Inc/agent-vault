//! The 1Password source's record. No JS source: new with 1Password sources
//! (docs/design/1password-source.md).

use av_core::secret::{ExposeSecret, SecretString};
use av_core::sources::onepassword::SourceItem;
use serde_json::json;

use super::backup::audit_text;
use super::helpers::*;
use crate::vault::*;

/// Not a real token: the shape only.
const TOKEN: &str = "ops_FAKESERVICEACCOUNTTOKENnotreal0123456789";
const NEW_TOKEN: &str = "ops_FAKEROTATEDTOKENnotreal9876543210";
const VAULT_ID: &str = "q4ab7de2fhj3kmn5prs6tvw8xy";

fn op_path() -> &'static str {
    if cfg!(windows) {
        r"C:\Program Files\1Password CLI\op.exe"
    } else {
        "/usr/local/bin/op"
    }
}

fn new<'a>(token: &'a SecretString, vault_id: &'a str) -> NewOnePasswordSource<'a> {
    NewOnePasswordSource {
        vault_id,
        vault_name: "agent-vault",
        op_path: op_path(),
        token,
    }
}

fn token_of(v: &Vault) -> Option<String> {
    v.onepassword_token()
        .unwrap()
        .map(|t| t.expose_secret().to_string())
}

#[test]
fn the_token_is_sealed_at_rest_and_never_shown_audited_or_passed_through() {
    let mut fx = fresh();
    let v = &mut fx.vault;
    let token = s(TOKEN);
    let view = v.set_onepassword_source(&new(&token, VAULT_ID)).unwrap();
    assert!(view.id.starts_with("src_"));
    assert_eq!(view.vault_id, VAULT_ID);
    assert_eq!(view.created_at, view.token_set_at);
    assert!(view.items.is_empty());
    assert_eq!(v.onepassword_source().unwrap(), Some(view.clone()));
    assert_eq!(token_of(v).as_deref(), Some(TOKEN));

    let shown = serde_json::to_string(&view).unwrap();
    for place in [snapshot(v).0, audit_text(v), shown] {
        assert!(!place.contains(TOKEN), "the token leaked");
        assert!(!place.contains("FAKESERVICE"), "part of the token leaked");
    }
    let r = &records(v, "source.added")[0];
    assert_eq!(
        (field(r, "id"), field(r, "vault_name"), field(r, "replaced")),
        (&json!(view.id), &json!("agent-vault"), &json!(false))
    );

    // The gateway's scrubbers see it like a credential.
    let all = v.all_secrets().unwrap();
    let mine: Vec<_> = all
        .iter()
        .filter(|x| x.label == SOURCE_TOKEN_LABEL)
        .collect();
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].secret.expose_secret(), TOKEN);
    let text = v
        .untrusted_text(&format!("upstream echoed {TOKEN} back"), 4096)
        .unwrap();
    assert!(!text.contains(TOKEN), "{text}");

    // It survives a reopen, and opens only once unlocked.
    let mut again = Vault::open(fx.dir.path()).unwrap();
    assert_eq!(again.onepassword_source().unwrap().unwrap().id, view.id);
    assert_eq!(code_of(again.onepassword_token()), "AV_LOCKED");
    again.unlock(None).unwrap();
    assert_eq!(token_of(&again).as_deref(), Some(TOKEN));
}

#[test]
fn a_new_token_for_the_same_vault_keeps_the_source_and_another_vault_is_refused() {
    let mut fx = fresh();
    let cred_id = fx.cred.id.clone();
    let v = &mut fx.vault;
    let first = v.set_onepassword_source(&new(&s(TOKEN), VAULT_ID)).unwrap();
    let item = SourceItem {
        cred_id: cred_id.clone(),
        slug: "github".into(),
        version: 3,
    };
    v.set_source_item("itm1", &item).unwrap();
    v.mark_source_checked().unwrap();
    let checked = v.onepassword_source().unwrap().unwrap().last_checked_at;
    assert!(checked.is_some());

    let rotated = s(NEW_TOKEN);
    let mut again = new(&rotated, VAULT_ID);
    again.vault_name = "renamed";
    let second = v.set_onepassword_source(&again).unwrap();
    assert_eq!(second.id, first.id);
    assert_eq!(second.created_at, first.created_at);
    assert_eq!(second.vault_name, "renamed");
    assert_eq!(second.last_checked_at, checked);
    assert_eq!(second.items.get("itm1"), Some(&item));
    assert_eq!(token_of(v).as_deref(), Some(NEW_TOKEN));
    let added = records(v, "source.added");
    assert_eq!(added.len(), 2);
    assert_eq!(field(&added[1], "replaced"), &json!(true));
    // The old token is gone from the scrubber's list, the new one is in.
    let labels: Vec<String> = v
        .all_secrets()
        .unwrap()
        .into_iter()
        .filter(|x| x.label == SOURCE_TOKEN_LABEL)
        .map(|x| x.secret.expose_secret().to_string())
        .collect();
    assert_eq!(labels, vec![NEW_TOKEN.to_string()]);

    let other = v.set_onepassword_source(&new(&s(TOKEN), "zzzzzzzzzzzzzzzzzzzzzzzzzz"));
    assert_eq!(code(other), rule("AV_POLICY_DENIED", Some("source_exists")));
    assert_eq!(v.onepassword_source().unwrap().unwrap().vault_id, VAULT_ID);
}

#[test]
fn bad_input_is_refused_without_quoting_the_token() {
    let mut fx = fresh();
    let v = &mut fx.vault;
    let not_ops = s("ghp_NOTAONEPASSWORDTOKEN0123456789");
    let spaced = s("ops_HAS A SPACE");
    let newline = s("ops_TWO\nLINES");
    let good = s(TOKEN);
    let mut cases = vec![
        new(&not_ops, VAULT_ID),
        new(&spaced, VAULT_ID),
        new(&newline, VAULT_ID),
        new(&good, "--vault"),
        new(&good, ""),
    ];
    let mut relative = new(&good, VAULT_ID);
    relative.op_path = "op";
    cases.push(relative);
    let mut unnamed = new(&good, VAULT_ID);
    unnamed.vault_name = "  ";
    cases.push(unnamed);
    for case in &cases {
        let r = v.set_onepassword_source(case);
        let msg = err_msg(v.set_onepassword_source(case));
        assert_eq!(
            code(r),
            rule("AV_POLICY_DENIED", Some("source_input")),
            "{case:?}"
        );
        for secret in ["NOTAONEPASSWORD", "HAS A SPACE", "TWO"] {
            assert!(!msg.contains(secret), "{msg}");
        }
    }
    assert_eq!(v.onepassword_source().unwrap(), None);
    assert!(records(v, "source.added").is_empty());
    assert!(!format!("{:?}", new(&good, VAULT_ID)).contains(TOKEN));
}

#[test]
fn removing_the_source_keeps_its_credentials() {
    let mut fx = fresh();
    let cred_id = fx.cred.id.clone();
    let v = &mut fx.vault;
    let before = v.list_credentials().unwrap().len();
    v.set_onepassword_source(&new(&s(TOKEN), VAULT_ID)).unwrap();
    let item = SourceItem {
        cred_id,
        slug: "github".into(),
        version: 1,
    };
    v.set_source_item("itm1", &item).unwrap();

    assert!(v.remove_onepassword_source().unwrap());
    assert_eq!(v.onepassword_source().unwrap(), None);
    assert_eq!(token_of(v), None);
    assert_eq!(v.list_credentials().unwrap().len(), before);
    assert!(v
        .all_secrets()
        .unwrap()
        .iter()
        .all(|x| x.label != SOURCE_TOKEN_LABEL));
    let r = &records(v, "source.removed")[0];
    assert_eq!(field(r, "credentials_kept"), &json!(1));
    assert!(!v.remove_onepassword_source().unwrap());
    assert_eq!(records(v, "source.removed").len(), 1);

    // With no source, state updates are refused rather than creating one.
    assert_eq!(code_of(v.set_source_item("itm1", &item)), "AV_NOT_FOUND");
    assert_eq!(code_of(v.mark_source_checked()), "AV_NOT_FOUND");
}

#[test]
fn a_locked_vault_shows_the_source_but_changes_and_opens_nothing() {
    let mut fx = fresh();
    let v = &mut fx.vault;
    v.set_onepassword_source(&new(&s(TOKEN), VAULT_ID)).unwrap();
    v.lock().unwrap();
    assert!(v.onepassword_source().unwrap().is_some());
    assert_eq!(code_of(v.onepassword_token()), "AV_LOCKED");
    assert_eq!(
        code_of(v.set_onepassword_source(&new(&s(NEW_TOKEN), VAULT_ID))),
        "AV_LOCKED"
    );
    assert_eq!(code_of(v.mark_source_checked()), "AV_LOCKED");
    assert_eq!(code_of(v.remove_onepassword_source()), "AV_LOCKED");
    v.unlock(None).unwrap();
    assert_eq!(token_of(v).as_deref(), Some(TOKEN));
}

#[test]
fn a_backup_leaves_the_token_out() {
    let mut fx = fresh();
    let v = &mut fx.vault;
    v.set_onepassword_source(&new(&s(TOKEN), VAULT_ID)).unwrap();
    let pass = s("correct horse battery staple");
    let out = crate::backup::export_backup(v, &pass).unwrap();
    let bundle = serde_json::to_value(&out.bundle).unwrap();
    let plain = crate::backup::open_bundle(&bundle, &pass).unwrap();
    let opened = serde_json::to_string(&plain).unwrap();
    assert!(!opened.contains(TOKEN), "the token is in the backup");
    assert!(!bundle.to_string().contains(TOKEN));
}
