#![cfg(all(windows, target_env = "msvc"))]

#[test]
fn the_cli_loads_static_dependencies_from_system32() {
    use windows_sys::Win32::System::Diagnostics::Debug::IMAGE_LOAD_CONFIG_DIRECTORY64;

    let image = std::fs::read(env!("CARGO_BIN_EXE_agent-vault")).unwrap();
    let word = |offset| u16::from_le_bytes(image[offset..offset + 2].try_into().unwrap());
    let dword = |offset| u32::from_le_bytes(image[offset..offset + 4].try_into().unwrap()) as usize;
    assert_eq!(&image[..2], b"MZ");
    let pe = dword(0x3c);
    assert_eq!(&image[pe..pe + 4], b"PE\0\0");
    let coff = pe + 4;
    let optional = coff + 20;
    assert_eq!(word(optional), 0x20b, "the release CLI is PE32+");
    let config_rva = dword(optional + 112 + 10 * 8);
    assert_ne!(config_rva, 0, "the CLI has no load config");
    let sections = optional + usize::from(word(coff + 16));
    let config = (0..usize::from(word(coff + 2)))
        .map(|i| sections + i * 40)
        .find_map(|section| {
            let rva = dword(section + 12);
            let raw_size = dword(section + 16);
            (rva..rva + raw_size)
                .contains(&config_rva)
                .then(|| dword(section + 20) + config_rva - rva)
        })
        .expect("the load config belongs to a file-backed section");
    let flags = std::mem::offset_of!(IMAGE_LOAD_CONFIG_DIRECTORY64, DependentLoadFlags);
    assert!(dword(config) >= flags + 2);
    assert_eq!(word(config + flags), 0x800);
}

#[test]
fn elevated_upgrade_options_are_handled_before_ordinary_cli_startup() {
    if av_daemon::peercred::effective_uid() != Some(0) {
        return;
    }
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_agent-vault"))
        .args(["upgrade", "--print-only"])
        .env_remove("AGENT_VAULT_ALLOW_ROOT")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("Run upgrade without options in an elevated PowerShell"));
}
