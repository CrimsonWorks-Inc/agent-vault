//! The `source` commands: a 1Password vault the daemon reads credentials
//! from, with a read-only service account. No JS source: new with 1Password
//! sources (docs/design/1password-source.md, "CLI").
//!
//! The CLI only carries the token to the daemon (read from the terminal,
//! never argv) and shows what a sync did; the daemon runs `op` and
//! decides what a sync may change.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use av_core::errors::Exit;
use av_core::secret::ExposeSecret;

use crate::cli::SourceAddArgs;
use crate::control_commands::clean_text;
use crate::policy_input::{text_flag, usage};
use crate::{CliError, Context, Outcome};

/// What `source list` suggests when there is no source yet.
const ADD_HINT: &str = "agent-vault source add 1password --vault <name>";

/// `source add [1password] --vault NAME [--op PATH]`, then a first sync.
pub async fn source_add(ctx: &Context, args: &SourceAddArgs) -> Outcome {
    let kind = args.kind.as_deref().unwrap_or("1password");
    if kind != "1password" {
        return Err(usage("the only kind of source is 1password"));
    }
    let vault = text_flag(args.vault.as_deref(), "--vault")?;
    let op_path = match args.op.as_deref() {
        Some(given) => absolute(Path::new(text_flag(Some(given), "--op")?))?,
        // The daemon looks where 1Password's installers put it, and checks
        // what it finds, before the token is asked for.
        None => found_op(&ctx.control("GET", "/v1/sources", None).await?)?,
    };
    let token = ctx.read_secret("1Password service-account token (not echoed): ")?;
    if token.expose_secret().is_empty() {
        return Err(usage("no token given"));
    }
    let body = json!({
        "kind": "1password",
        "vault": vault,
        "op_path": op_path.to_string_lossy(),
        "value": token.expose_secret(),
    });
    let r = ctx
        .control_with_presence("POST", "/v1/sources", Some(&body))
        .await?;
    let mut lines = vec![format!(
        "{} 1Password vault {} with {}",
        ctx.paint("32", "source set:"),
        text(&r, "vault_name"),
        text(&r, "op_path"),
    )];
    // The first sync, now, so the credentials are there when this returns.
    match ctx
        .control("POST", "/v1/sources/sync", Some(&json!({})))
        .await
    {
        Ok(synced) => {
            let (more, failed) = sync_lines(ctx, &synced);
            lines.extend(more);
            lines.push(ctx.paint(
                "2",
                "from now on it syncs every 15 minutes while the vault is unlocked",
            ));
            ctx.out(
                Some(&lines.join("\n")),
                &json!({"source": r, "sync": synced}),
            );
            Ok(if failed { Exit::Failure.code() } else { 0 })
        }
        Err(e) => {
            lines.push(format!(
                "{} the first sync failed ({}); it runs again within 15 minutes, or: agent-vault source sync",
                ctx.paint("31", "error"),
                one_line(&e.message)
            ));
            ctx.out(
                Some(&lines.join("\n")),
                &json!({"source": r, "sync_error": one_line(&e.message)}),
            );
            Ok(Exit::Failure.code())
        }
    }
}

/// `source sync`: what the source would do at its next check, now.
pub async fn source_sync(ctx: &Context) -> Outcome {
    let synced = ctx
        .control("POST", "/v1/sources/sync", Some(&json!({})))
        .await?;
    let (lines, failed) = sync_lines(ctx, &synced);
    ctx.out(Some(&lines.join("\n")), &synced);
    Ok(if failed { Exit::Failure.code() } else { 0 })
}

/// What a sync did, and what it left for the owner; and whether a row failed.
fn sync_lines(ctx: &Context, synced: &Value) -> (Vec<String>, bool) {
    let results: Vec<Value> = synced
        .get("results")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let (mut lines, failed) = result_lines(ctx, &results);
    if lines.is_empty() {
        lines.push("everything is in step with 1Password".into());
    }
    lines.extend(needs_you_lines(ctx, synced.get("needs_you")));
    (lines, failed)
}

/// Rows a sync left for the owner: it never changes where a key goes.
fn needs_you_lines(ctx: &Context, needs: Option<&Value>) -> Vec<String> {
    let rows: Vec<&Value> = needs
        .and_then(Value::as_array)
        .map(|a| a.iter().collect())
        .unwrap_or_default();
    if rows.is_empty() {
        return Vec::new();
    }
    let mut lines = vec![ctx.paint(
        "33",
        &format!(
            "{} item{} need{} you (a sync never changes where a key goes):",
            rows.len(),
            if rows.len() == 1 { "" } else { "s" },
            if rows.len() == 1 { "s" } else { "" }
        ),
    )];
    for r in rows {
        let name = match text(r, "slug") {
            s if s.is_empty() => text(r, "title"),
            s => s,
        };
        lines.push(format!("  {}  {}", name, text(r, "detail")));
    }
    lines
}

/// One line per synced row, and whether any failed.
fn result_lines(ctx: &Context, results: &[Value]) -> (Vec<String>, bool) {
    let width = results
        .iter()
        .map(|x| text(x, "slug").chars().count())
        .max()
        .unwrap_or(0);
    let mut failed = false;
    let lines = results
        .iter()
        .map(|x| {
            let outcome = text(x, "outcome");
            failed |= outcome == "failed";
            let code = match outcome.as_str() {
                "failed" => "31",
                "unchanged" => "2",
                _ => "32",
            };
            let detail = text(x, "detail");
            let line = format!(
                "{}  {:<width$}  {}",
                ctx.paint(code, &format!("{outcome:<9}")),
                text(x, "slug"),
                outcome_note(&outcome, &detail),
            );
            line.trim_end().to_string()
        })
        .collect();
    (lines, failed)
}

/// `source list`.
pub async fn source_list(ctx: &Context) -> Outcome {
    let r = ctx.control("GET", "/v1/sources", None).await?;
    let sources = r
        .get("sources")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut lines = Vec::new();
    if sources.is_empty() {
        lines.push(format!("no source; set one up with: {ADD_HINT}"));
    }
    let sync = r.get("sync").cloned().unwrap_or(Value::Null);
    for s in &sources {
        let made: Vec<String> = s
            .get("items")
            .and_then(Value::as_object)
            .map(|items| {
                items
                    .values()
                    .filter_map(|i| i.get("slug").and_then(Value::as_str))
                    .map(one_line)
                    .collect()
            })
            .unwrap_or_default();
        lines.push(format!(
            "{}  vault {} ({})",
            ctx.paint("1", "1password"),
            text(s, "vault_name"),
            text(s, "vault_id")
        ));
        lines.push(format!("  op       {}", text(s, "op_path")));
        lines.push(format!("  token    set {}", when(s.get("token_set_at"))));
        lines.push(format!("  checked  {}", when(s.get("last_checked_at"))));
        lines.push(if made.is_empty() {
            "  made     nothing yet".into()
        } else {
            format!("  made     {}", made.join(", "))
        });
        lines.push(format!(
            "  sync     every {} minutes while the vault is unlocked",
            text(&sync, "every_minutes")
        ));
        let last = sync.get("last").cloned().unwrap_or(Value::Null);
        if last.is_object() {
            let results: Vec<Value> = last
                .get("results")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let what = if let Some(e) = last.get("error").and_then(Value::as_str) {
                ctx.paint("31", &format!("failed: {}", one_line(e)))
            } else {
                outcome_counts(&results)
            };
            lines.push(format!("  last     {}: {what}", when(last.get("at"))));
            // What failed, and why: the count alone leaves nothing to act on.
            let failed: Vec<Value> = results
                .iter()
                .filter(|x| text(x, "outcome") == "failed")
                .cloned()
                .collect();
            let (failed, _) = result_lines(ctx, &failed);
            lines.extend(failed.into_iter().map(|l| format!("  {l}")));
            lines.extend(needs_you_lines(ctx, last.get("needs_you")));
        }
    }
    ctx.out(Some(&lines.join("\n")), &r);
    Ok(0)
}

/// `source rm`.
pub async fn source_rm(ctx: &Context) -> Outcome {
    let r = ctx
        .control("POST", "/v1/sources/remove", Some(&json!({})))
        .await?;
    let human = if r.get("removed") == Some(&Value::Bool(true)) {
        "source removed; the credentials it made stay, as ordinary credentials"
    } else {
        "there was no source"
    };
    ctx.out(Some(human), &r);
    Ok(0)
}

/// What a sync did, counted by outcome ("2 added, 1 failed"), as the web
/// page says it (`syncToast` in web/src/components/sources/sourceText.js).
fn outcome_counts(results: &[Value]) -> String {
    let parts: Vec<String> = ["added", "updated", "adopted", "unchanged", "failed"]
        .iter()
        .filter_map(|outcome| {
            let n = results
                .iter()
                .filter(|r| text(r, "outcome") == *outcome)
                .count();
            (n > 0).then(|| format!("{n} {outcome}"))
        })
        .collect();
    if parts.is_empty() {
        "nothing to change".into()
    } else {
        parts.join(", ")
    }
}

fn outcome_note(outcome: &str, detail: &str) -> String {
    match outcome {
        "added" => "new credential".into(),
        "updated" => "new key; sessions keep working, the old key is retired in 24 h".into(),
        "unchanged" => "same key".into(),
        "adopted" => "now kept in step with 1Password".into(),
        _ => detail.to_string(),
    }
}

/// One line of text the daemon sent (1Password titles and details among
/// it): controls, bidi and escape characters removed, line breaks and tabs
/// made spaces. The CLI's own colour codes are added after this, so they
/// are never stripped with it.
fn one_line(raw: &str) -> String {
    clean_text(raw).replace(['\n', '\t'], " ")
}

fn text(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::String(s)) => one_line(s),
        Some(Value::Null) | None => String::new(),
        Some(other) => one_line(&other.to_string()),
    }
}

/// An ISO timestamp as `YYYY-MM-DD HH:MM UTC`; `never` when absent.
fn when(v: Option<&Value>) -> String {
    match v.and_then(Value::as_str).map(one_line) {
        Some(s) if s.len() >= 16 && s.as_bytes()[10] == b'T' && s.is_char_boundary(16) => {
            format!("{} {} UTC", &s[..10], &s[11..16])
        }
        Some(s) if !s.is_empty() => s,
        _ => "never".into(),
    }
}

fn absolute(p: &Path) -> Result<PathBuf, CliError> {
    std::path::absolute(p).map_err(|e| usage(format!("--op: {e}")))
}

/// The `op` the daemon found where 1Password's installers put it (never on
/// `PATH`, which the owner's account, and so an agent, can change), from
/// `GET /v1/sources`; else why not and how to install it.
fn found_op(listed: &Value) -> Result<PathBuf, CliError> {
    let op = &listed["setup"]["1password"]["op"];
    if let Some(path) = op["path"].as_str().filter(|p| !p.is_empty()) {
        return Ok(PathBuf::from(path));
    }
    let say = |k: &str| clean_text(op["install"][k].as_str().unwrap_or_default());
    let (how, command, url) = (say("how"), say("command"), say("url"));
    let mut next = if how.is_empty() {
        "Install it for the whole machine".to_string()
    } else {
        format!("{how} {command}")
            .trim_end()
            .trim_end_matches('.')
            .to_string()
    };
    if !url.is_empty() {
        next.push_str(&format!(" (see {url})"));
    }
    next.push_str(". Then run this again, or give its path with --op <path>.");
    Err(CliError {
        message: op["problem"].as_str().map_or_else(
            || "the 1Password CLI (op) was not found where 1Password's installers put it".into(),
            clean_text,
        ),
        exit: Exit::Usage,
        next: Some(next),
        problem: None,
        skew: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(color: bool) -> Context {
        Context {
            json: false,
            socket: PathBuf::new(),
            color,
        }
    }

    #[test]
    fn a_sync_is_counted_by_outcome_and_a_failure_says_why() {
        let results = [
            json!({"outcome": "added", "slug": "lab-ha"}),
            json!({"outcome": "unchanged", "slug": "gh"}),
            json!({"outcome": "failed", "slug": "cf", "detail": "op timed out"}),
        ];
        assert_eq!(outcome_counts(&results), "1 added, 1 unchanged, 1 failed");
        assert_eq!(outcome_counts(&[]), "nothing to change");
        let (lines, failed) = result_lines(&ctx(false), &results);
        assert!(failed);
        assert!(lines[0].starts_with("added") && lines[0].contains("new credential"));
        assert!(lines[2].starts_with("failed") && lines[2].ends_with("op timed out"));
        let (_, failed) = result_lines(&ctx(false), &results[..2]);
        assert!(!failed);
    }

    #[test]
    fn colour_is_kept_and_escapes_from_1password_are_not() {
        let esc = char::from(0x1b);
        let needs =
            json!([{"slug": "", "title": format!("Lab {esc}[31mHA{esc}[0m"), "detail": "no host"}]);
        let lines = needs_you_lines(&ctx(true), Some(&needs)).join("\n");
        assert!(
            lines.contains(&format!("{esc}[33m1 item needs you")),
            "{lines:?}"
        );
        assert!(lines.contains("Lab [31mHA[0m"), "{lines:?}");
        assert!(!lines.contains(&format!("{esc}[31m")), "{lines:?}");
    }

    #[test]
    fn timestamps_are_shortened() {
        assert_eq!(
            when(Some(&json!("2026-11-30T12:34:56.789Z"))),
            "2026-11-30 12:34 UTC"
        );
        assert_eq!(when(Some(&Value::Null)), "never");
    }

    #[test]
    fn op_comes_from_the_daemon_or_the_owner_is_told_how_to_install_it() {
        let setup = |op: Value| json!({"sources": [], "setup": {"1password": {"op": op}}});
        let install =
            json!({"how": "From here:", "command": "get op", "url": "https://example.test/op"});
        assert_eq!(
            found_op(&setup(
                json!({"path": "/usr/bin/op", "problem": null, "install": install})
            ))
            .unwrap(),
            PathBuf::from("/usr/bin/op")
        );
        let missing = found_op(&setup(
            json!({"path": null, "problem": null, "install": install}),
        ))
        .unwrap_err();
        assert_eq!(
            missing.message,
            "the 1Password CLI (op) was not found where 1Password's installers put it"
        );
        assert_eq!(
            missing.next.as_deref(),
            Some("From here: get op (see https://example.test/op). Then run this again, or give its path with --op <path>.")
        );
        let refused = found_op(&setup(json!({"path": null, "problem": "refusing to run /usr/local/bin/op: \u{1b}[2Jx", "install": install})))
            .unwrap_err();
        assert!(refused
            .message
            .starts_with("refusing to run /usr/local/bin/op"));
        assert!(!refused.message.contains('\u{1b}'));
        // A daemon from before the setup was listed.
        let old = found_op(&json!({"sources": []})).unwrap_err();
        assert_eq!(
            old.next.as_deref(),
            Some("Install it for the whole machine. Then run this again, or give its path with --op <path>.")
        );
    }
}
