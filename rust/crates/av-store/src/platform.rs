//! File and directory protection, per platform. On Unix this is mode
//! 0600/0700 with `O_NOFOLLOW`; on Windows there are no modes, so the same
//! guarantee is a protected DACL admitting only the owner (plus SYSTEM),
//! applied through [`crate::mlock::winacl`], and symlink refusal uses the
//! file type from `symlink_metadata`, which Windows reports the same way.
//! See docs/windows.md for the mapping.

use std::path::Path;

/// Make a file private to its owner: mode 0600 on Unix, an owner-only DACL
/// on Windows.
pub fn set_file_private(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
    }
    #[cfg(windows)]
    {
        crate::mlock::winacl::protect_owner_only(path)
    }
}

/// Make a directory private to its owner: mode 0700 on Unix, an owner-only
/// DACL on Windows.
pub fn set_dir_private(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
    }
    #[cfg(windows)]
    {
        crate::mlock::winacl::protect_owner_only(path)
    }
}

/// Create a directory (and parents) and make it private to its owner.
pub fn create_dir_private(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true).mode(0o700);
        b.create(path)?;
    }
    #[cfg(windows)]
    {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let sid = crate::mlock::winacl::current_user_sid()?;
        let result = crate::mlock::winacl::create_secured_dir(
            path,
            &format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{sid})"),
        );
        if let Err(error) = result {
            if error.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(error);
            }
            let meta = std::fs::symlink_metadata(path)?;
            if !meta.is_dir() || is_link(&meta) {
                return Err(std::io::ErrorKind::InvalidInput.into());
            }
        }
    }
    #[cfg(unix)]
    {
        Ok(())
    }
    #[cfg(windows)]
    set_dir_private(path)
}

/// Apply the private-file options to an open-options builder: mode 0600 and
/// `O_NOFOLLOW` on Unix; on Windows the DACL is applied after creation by
/// [`set_file_private`], and callers check `symlink_metadata` first.
pub fn open_options_private(opts: &mut std::fs::OpenOptions) -> &mut std::fs::OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT)
    }
}

/// Whether the file at `path` is owned by the user of the open handle `f`.
/// On Windows the owner-only DACL is the ownership guarantee, and a regular
/// file in a private directory is the owner's, so this reports true for a
/// regular file (the DACL check happens at directory level).
#[cfg(unix)]
pub fn handle_owns(f: &std::fs::File, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (f.metadata(), std::fs::symlink_metadata(path)) {
        (Ok(mine), Ok(st)) => st.file_type().is_file() && st.uid() == mine.uid(),
        _ => false,
    }
}

/// Check the Windows owner SID instead of a Unix uid.
#[cfg(windows)]
pub fn handle_owns(_f: &std::fs::File, path: &Path) -> bool {
    crate::mlock::winacl::owns_regular_file(path)
}

/// Refuse links and other Windows reparse points when a regular path is expected.
pub fn is_link(meta: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    return meta.file_type().is_symlink();
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
}

/// The mode bits of a file on Unix; on Windows there are no mode bits, so
/// this returns 0600 when the path exists (tests gate mode assertions with
/// `#[cfg(unix)]` where the bits themselves are the behaviour).
pub fn mode_of(path: &Path) -> std::io::Result<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Ok(std::fs::metadata(path)?.permissions().mode())
    }
    #[cfg(windows)]
    {
        let _ = std::fs::metadata(path)?;
        Ok(0o600)
    }
}
