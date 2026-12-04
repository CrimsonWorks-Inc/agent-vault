//! Whether an `op` binary may be run with the source's token: only one the
//! system owns (Administrators or root), on a path no other account can
//! change, so only an administrator could swap it. Checked before every
//! run; a refusal is never downgraded to a warning. No JS source: new with
//! 1Password sources (docs/design/1password-source.md).
//!
//! The rules are pure functions ([`owner_problem`], [`ace_problem`],
//! [`mode_problem`]) so every platform's tests cover them; the platform part
//! only reads owners, ACLs and modes.

use std::path::{Path, PathBuf};

/// Windows accounts that may own or change the binary and its folders:
/// Administrators, SYSTEM and TrustedInstaller.
pub const TRUSTED_SIDS: [&str; 3] = [
    "S-1-5-32-544",
    "S-1-5-18",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
];

/// Where on the path an ACL entry applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// The binary itself.
    File,
    /// A folder above it.
    Folder,
    /// The drive root, where anyone may create folders but not replace them.
    Root,
}

/// The ACE flag for an entry that only passes to children.
const INHERIT_ONLY_ACE: u8 = 0x08;
/// `FILE_WRITE_DATA`, `FILE_ADD_FILE` on a folder.
const WRITE_DATA: u32 = 0x0002;
/// `FILE_APPEND_DATA`, `FILE_ADD_SUBDIRECTORY` on a folder.
const APPEND_DATA: u32 = 0x0004;
/// `FILE_DELETE_CHILD`.
const DELETE_CHILD: u32 = 0x0040;
/// `DELETE`.
const DELETE: u32 = 0x0001_0000;
/// `WRITE_DAC`.
const WRITE_DAC: u32 = 0x0004_0000;
/// `WRITE_OWNER`.
const WRITE_OWNER: u32 = 0x0008_0000;
/// `MAXIMUM_ALLOWED`.
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
/// `GENERIC_ALL`.
const GENERIC_ALL: u32 = 0x1000_0000;
/// `GENERIC_WRITE`.
const GENERIC_WRITE: u32 = 0x4000_0000;

/// Why a Windows owner may not own the binary or a folder above it.
pub fn owner_problem(sid: &str) -> Option<String> {
    (!TRUSTED_SIDS.contains(&sid))
        .then(|| format!("it is owned by {sid}, not Administrators, SYSTEM or TrustedInstaller"))
}

/// Why an allow entry lets someone other than the system change what runs:
/// write or replace the binary, add to or delete from a folder above it, or
/// take any of them over. Entries that only pass to children are skipped.
pub fn ace_problem(sid: &str, mask: u32, flags: u8, place: Place) -> Option<String> {
    if flags & INHERIT_ONLY_ACE != 0 || TRUSTED_SIDS.contains(&sid) {
        return None;
    }
    let take_over = DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL | MAXIMUM_ALLOWED;
    let risky = match place {
        Place::File => take_over | WRITE_DATA | APPEND_DATA | GENERIC_WRITE,
        Place::Folder => take_over | WRITE_DATA | APPEND_DATA | DELETE_CHILD | GENERIC_WRITE,
        Place::Root => take_over | DELETE_CHILD,
    };
    (mask & risky != 0).then(|| format!("{sid} may change it (access 0x{mask:08x})"))
}

/// Why a Unix file or folder on the path is not the system's: not owned by
/// root, or writable by its group or others.
pub fn mode_problem(uid: u32, mode: u32) -> Option<String> {
    if uid != 0 {
        return Some(format!("it is owned by uid {uid}, not root"));
    }
    (mode & 0o022 != 0).then(|| "its group or other users may write to it".to_string())
}

/// A path as the owner typed it (no `\\?\` prefix).
pub fn shown(path: &Path) -> String {
    let s = path.display().to_string();
    s.strip_prefix(r"\\?\").map(str::to_string).unwrap_or(s)
}

/// Check `path` and return the file to run: its canonical path, so a link
/// changed after the check is not followed.
pub fn check(path: &Path) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err(format!("{} is not an absolute path", shown(path)));
    }
    let real =
        std::fs::canonicalize(path).map_err(|e| format!("{} can't be opened: {e}", shown(path)))?;
    let meta =
        std::fs::metadata(&real).map_err(|e| format!("{} can't be opened: {e}", shown(&real)))?;
    if !meta.is_file() {
        return Err(format!("{} is not a file", shown(&real)));
    }
    if !on_this_machine(&real) {
        return Err(format!(
            "refusing to run {}: it is not on a drive of this machine, and a share's server says who owns it",
            shown(&real)
        ));
    }
    platform_check(&real).map_err(|why| format!("refusing to run {}: {why}", shown(&real)))?;
    // The path as given is followed again on every run: a link in a folder
    // the owner's account can change could be pointed elsewhere.
    if path != real {
        platform_check(path).map_err(|why| format!("refusing to run {}: {why}", shown(path)))?;
    }
    Ok(real)
}

/// Whether a canonical path is on a local drive (`\\?\C:\`), not a share
/// (`\\?\UNC\`). Elsewhere every path is.
fn on_this_machine(real: &Path) -> bool {
    use std::path::{Component, Prefix};
    match real.components().next() {
        Some(Component::Prefix(p)) => matches!(p.kind(), Prefix::VerbatimDisk(_) | Prefix::Disk(_)),
        _ => !cfg!(windows),
    }
}

#[cfg(windows)]
fn platform_check(real: &Path) -> Result<(), String> {
    use av_store::mlock::winacl::{dacl_allow_aces, directory_owner};
    let chain: Vec<&Path> = real.ancestors().collect();
    for (i, p) in chain.iter().enumerate() {
        // `op`'s own folder always gets the folder rule, even when that
        // folder is a drive root (`C:\op.exe`), where users may add folders.
        let place = if i == 0 {
            Place::File
        } else if i + 1 == chain.len() && i >= 2 {
            Place::Root
        } else {
            Place::Folder
        };
        let at = |why: String| {
            if i == 0 {
                why
            } else {
                format!("{}: {why}", shown(p))
            }
        };
        let owner = directory_owner(p).ok_or_else(|| at("its owner can't be read".into()))?;
        if let Some(why) = owner_problem(&owner) {
            return Err(at(why));
        }
        let aces =
            dacl_allow_aces(p).map_err(|e| at(format!("its access list can't be read: {e}")))?;
        for a in aces {
            if let Some(why) = ace_problem(&a.sid, a.mask, a.flags, place) {
                return Err(at(why));
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn platform_check(real: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    for (i, p) in real.ancestors().enumerate() {
        let m = std::fs::metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
        if let Some(why) = mode_problem(m.uid(), m.mode()) {
            return Err(if i == 0 {
                why
            } else {
                format!("{}: {why}", p.display())
            });
        }
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn platform_check(_real: &Path) -> Result<(), String> {
    Err("this platform has no trust check for op".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const USERS: &str = "S-1-5-32-545";
    const AUTHENTICATED: &str = "S-1-5-11";
    const SOMEONE: &str = "S-1-5-21-1-2-3-1001";
    const READ_EXECUTE: u32 = 0x0012_00a9;
    const MODIFY: u32 = 0x0013_01bf;
    const FULL: u32 = 0x001f_01ff;

    #[test]
    fn only_the_system_may_own_it() {
        for sid in TRUSTED_SIDS {
            assert_eq!(owner_problem(sid), None);
        }
        assert!(owner_problem(SOMEONE).unwrap().contains(SOMEONE));
        assert!(owner_problem(USERS).is_some());
    }

    #[test]
    fn reading_and_running_are_fine_changing_is_not() {
        for place in [Place::File, Place::Folder, Place::Root] {
            assert_eq!(
                ace_problem(USERS, READ_EXECUTE, 0, place),
                None,
                "{place:?}"
            );
            for sid in TRUSTED_SIDS {
                assert_eq!(ace_problem(sid, FULL, 0, place), None);
            }
            assert!(ace_problem(SOMEONE, FULL, 0, place).is_some(), "{place:?}");
            assert!(ace_problem(SOMEONE, GENERIC_ALL, 0, place).is_some());
            assert!(ace_problem(SOMEONE, WRITE_DAC, 0, place).is_some());
            assert!(ace_problem(SOMEONE, WRITE_OWNER, 0, place).is_some());
        }
        for place in [Place::File, Place::Folder] {
            assert!(ace_problem(AUTHENTICATED, MODIFY, 0, place).is_some());
            assert!(ace_problem(USERS, WRITE_DATA, 0, place).is_some());
            assert!(ace_problem(USERS, GENERIC_WRITE, 0, place).is_some());
            assert!(ace_problem(USERS, DELETE, 0, place).is_some());
        }
        assert!(ace_problem(USERS, DELETE_CHILD, 0, Place::Folder).is_some());
    }

    #[test]
    fn a_drive_root_may_let_users_make_folders_but_not_remove_them() {
        // C:\ grants Authenticated Users "create folders" on itself and
        // "modify" to what is created below (inherit-only).
        assert_eq!(
            ace_problem(AUTHENTICATED, APPEND_DATA, 0, Place::Root),
            None
        );
        assert_eq!(ace_problem(AUTHENTICATED, MODIFY, 0x0b, Place::Root), None);
        assert!(ace_problem(AUTHENTICATED, DELETE_CHILD, 0, Place::Root).is_some());
        // The same entries on a folder above op are refused.
        assert!(ace_problem(AUTHENTICATED, APPEND_DATA, 0, Place::Folder).is_some());
        // Inherit-only entries never apply to the object itself.
        assert_eq!(
            ace_problem(SOMEONE, FULL, INHERIT_ONLY_ACE, Place::Folder),
            None
        );
    }

    #[test]
    fn unix_modes() {
        assert_eq!(mode_problem(0, 0o100755), None);
        // The apt package installs op setgid to its own group.
        assert_eq!(mode_problem(0, 0o102755), None);
        assert!(mode_problem(501, 0o100755).unwrap().contains("uid 501"));
        assert!(mode_problem(0, 0o100775).is_some());
        assert!(mode_problem(0, 0o100757).is_some());
        assert!(
            mode_problem(0, 0o041777).is_some(),
            "a sticky world-writable folder"
        );
    }

    #[test]
    fn a_relative_or_missing_path_is_refused() {
        assert!(check(Path::new("op")).unwrap_err().contains("absolute"));
        let missing = std::env::temp_dir().join("av-no-such-op-binary");
        assert!(check(&missing).unwrap_err().contains("can't be opened"));
        let dir = std::env::temp_dir();
        assert!(check(&dir).unwrap_err().contains("not a file"));
    }

    #[test]
    fn a_binary_the_owner_built_is_refused() {
        #[cfg(unix)]
        if crate::peercred::effective_uid() == 0 {
            return; // as root, a file it builds is root's own
        }
        #[cfg(windows)]
        let _held;
        // This test binary: a file this account built. (Not the stand-in
        // `op`: the platform mutation job runs `--lib`, which builds no examples.)
        #[allow(unused_mut)]
        let mut fake = std::env::current_exe().unwrap();
        // Elevated (as CI's Windows runners are), what an administrator
        // makes is owned by Administrators. So put the stand-in in a folder
        // this account owns that only Administrators and SYSTEM may change:
        // then the owner rule, and only it, refuses it.
        #[cfg(windows)]
        if crate::peercred::effective_uid() == Some(0) {
            let (dir, inside) = owned_by_me_writable_by_admins(&fake);
            _held = dir;
            fake = inside;
        }
        let why = check(&fake).unwrap_err();
        assert!(why.starts_with("refusing to run"), "{why}");
        assert!(why.contains("owned by"), "{why}");
    }

    #[test]
    fn a_share_is_never_trusted() {
        #[cfg(windows)]
        {
            assert!(on_this_machine(Path::new(r"\\?\C:\Program Files\op.exe")));
            assert!(!on_this_machine(Path::new(r"\\?\UNC\server\share\op.exe")));
            assert!(!on_this_machine(Path::new(r"\\server\share\op.exe")));
        }
        #[cfg(unix)]
        assert!(on_this_machine(Path::new("/usr/bin/op")));
    }

    /// A link in a folder this account owns is refused, even to a binary
    /// the system owns: it could be pointed elsewhere before the next run.
    #[cfg(unix)]
    #[test]
    fn a_link_the_owner_could_repoint_is_refused() {
        if crate::peercred::effective_uid() == 0 {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("op");
        std::os::unix::fs::symlink("/bin/sh", &link).unwrap();
        let why = check(&link).unwrap_err();
        assert!(why.contains(&link.display().to_string()), "{why}");
    }

    /// A folder owned by this account, writable only by Administrators and
    /// SYSTEM, holding a copy of `file`. Removed when the guard drops.
    #[cfg(windows)]
    fn owned_by_me_writable_by_admins(file: &Path) -> (tempfile::TempDir, PathBuf) {
        use av_store::mlock::winacl::{create_secured_dir, current_user_sid};
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("op");
        let me = current_user_sid().unwrap();
        create_secured_dir(&dir, &format!("O:{me}D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)")).unwrap();
        let inside = dir.join(file.file_name().unwrap());
        std::fs::copy(file, &inside).unwrap();
        (base, inside)
    }
}
