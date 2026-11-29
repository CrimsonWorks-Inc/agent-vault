//! `agent-vault` (also installed as `av`). Ports `bin/agent-vault.js`: refuse
//! root, parse, run, exit with the command's status.

use clap::Parser;

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    // Windows archives carry the setup entry in the CLI executable.
    #[cfg(windows)]
    if argv.get(1).is_some_and(|arg| arg == "system-setup") {
        std::process::exit(av_cli::setup::run_setup_argv(&argv[2..]).code());
    }
    #[cfg(windows)]
    if argv.get(1).is_some_and(|arg| arg == "upgrade")
        && av_daemon::peercred::effective_uid() == Some(0)
    {
        if argv.len() != 2 {
            eprintln!("Run upgrade without options in an elevated PowerShell. Use an ordinary shell to preview the command.");
            std::process::exit(av_core::errors::Exit::Usage.code());
        }
        std::process::exit(av_cli::setup::run_windows_upgrade().code());
    }
    if let Some(exit) = av_cli::refuse_root(&argv) {
        std::process::exit(exit.code());
    }
    let prepared = match av_cli::prepare(&argv) {
        Ok(prepared) => prepared,
        Err(err) => {
            let json = argv.iter().any(|a| a == "--json");
            std::process::exit(av_cli::emit(&err, json).code());
        }
    };
    if prepared.version {
        std::process::exit(av_cli::print_version(prepared.json).code());
    }
    if let Some(topic) = &prepared.help_topic {
        std::process::exit(av_cli::print_help_topic(topic, prepared.json).code());
    }
    let cli = match av_cli::Cli::try_parse_from(&prepared.argv) {
        Ok(cli) => cli,
        Err(err) => std::process::exit(av_cli::clap_failure(err, &prepared.argv).code()),
    };
    std::process::exit(av_cli::run(cli));
}
