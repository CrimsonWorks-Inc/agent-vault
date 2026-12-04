//! Credential sources: places agent-vault can take credentials from, so the
//! owner manages keys in one place. Pure logic only; the daemon runs the
//! tools and applies the plans. No JS source: new with 1Password sources
//! (docs/design/1password-source.md).

pub mod onepassword;
