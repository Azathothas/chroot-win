//! `chroot-win` — a userspace chroot/proot for Windows.
//!
//! Named `chroot-win`, never `chroot`: an MSYS2, Git-for-Windows or Cygwin
//! install may already have a `chroot` on `PATH`, and shadowing it would be a
//! nasty surprise.

mod args;

use std::process::ExitCode;

use args::{Command, RunArgs};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match args::parse(&argv) {
        Ok(cmd) => run(cmd),
        Err(e) => {
            eprintln!("chroot-win: {e}");
            eprintln!("Try 'chroot-win --help' for more information.");
            ExitCode::from(args::exit_code::CANCELED as u8)
        }
    }
}

fn run(cmd: Command) -> ExitCode {
    match cmd {
        Command::Help => {
            print!("{}", help_text());
            ExitCode::SUCCESS
        }
        Command::Version => {
            println!("chroot-win {VERSION}");
            println!("License 0BSD: <https://spdx.org/licenses/0BSD.html>");
            println!("This is free software: you are free to change and redistribute it.");
            ExitCode::SUCCESS
        }
        Command::Probe => probe(),
        Command::List => not_yet("list", "M0"),
        Command::Pull { .. } => not_yet("pull", "M0"),
        Command::Run(r) => run_jail(*r),
    }
}

fn probe() -> ExitCode {
    let checks = cw_nt::probe::run_all();
    let width = checks.iter().map(|c| c.id.len()).max().unwrap_or(0);
    for c in &checks {
        println!("{:<7}{:<width$}  {}", c.verdict.to_string(), c.id, c.claim);
        if !c.detail.is_empty() {
            println!("       {:<width$}  {}", "", c.detail);
        }
    }
    println!();
    if cw_nt::probe::all_required_passed(&checks) {
        println!("All required checks passed.");
        ExitCode::SUCCESS
    } else {
        println!("Some required checks FAILED; see PROTOTYPE.md §14.");
        ExitCode::from(args::exit_code::CANCELED as u8)
    }
}

fn run_jail(r: RunArgs) -> ExitCode {
    // Non-negotiable #3: refuse a rootfs or bind that would put the host at
    // risk, before anything is mapped.
    if let Err(e) = cw_core::check_host_path(&r.rootfs, "rootfs", false) {
        eprintln!("chroot-win: {e}");
        return ExitCode::from(args::exit_code::CANCELED as u8);
    }
    for b in &r.binds {
        if let Err(e) = cw_core::check_host_path(&b.host, "bind", false) {
            eprintln!("chroot-win: {e}");
            return ExitCode::from(args::exit_code::CANCELED as u8);
        }
    }
    if !cw_nt::is_supported_host() {
        eprintln!("chroot-win: this build cannot create a jail (not a Windows host)");
        return ExitCode::from(args::exit_code::CANCELED as u8);
    }
    not_yet("run", "M1 (pe) / M4 (elf)")
}

fn not_yet(what: &str, milestone: &str) -> ExitCode {
    eprintln!("chroot-win: '{what}' is not implemented yet (planned for {milestone}).");
    eprintln!("            See PROTOTYPE.md §11 for what is built and what is next.");
    ExitCode::from(args::exit_code::CANCELED as u8)
}

fn help_text() -> String {
    format!(
        "\
Usage: chroot-win [OPTION]... NEWROOT [COMMAND [ARG]...]
       chroot-win {{pull|list|probe}} [OPTION]...

Run COMMAND with root directory set to NEWROOT, on Windows, in userspace.

coreutils chroot(8) options:
      --groups=G_LIST      supplementary groups as g1,g2,..,gN
      --userspec=USER:GROUP
                           user and group (ID) to use
      --skip-chdir         do not change working directory to '/'
                           (only permitted if NEWROOT is old '/')
      --help               display this help and exit
      --version            output version information and exit

proot(1) options:
  -r, --rootfs=PATH        use PATH as the guest root filesystem
  -b, --bind=SPEC          make a host path visible in the guest;
  -m, --mount=SPEC         SPEC is HOST[:GUEST[!]]  (! = do not dereference)
  -w, --pwd=PATH, --cwd=PATH
                           initial working directory (default '/')
  -k, --kernel-release=STR what `uname -r` reports
  -0, --root-id            appear as root (same as -i 0:0)
  -i, --change-id=UID:GID  appear as UID:GID
  -R PATH                  -r PATH plus the recommended binds
  -S PATH                  -0 -r PATH plus a minimal, safer bind set
  -v, --verbose=LEVEL      debug output; negative is quiet
  -V, --version, --about   as --version
  -h, --help, --usage      as --help

chroot-win options:
      --backend=BACKEND    auto (default), elf, or pe
      --allow-unsafe-paths permit a rootfs or bind that covers a whole
                           volume, a Windows directory, or a user profile

If no command is given, run '\"$SHELL\" -i' (default: '/bin/sh -i').

Exit status:
  125  chroot-win itself failed
  126  COMMAND was found but could not be invoked
  127  COMMAND was not found

chroot-win {VERSION}.  Full documentation: PROTOTYPE.md
"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn help_documents_every_flag_the_parser_accepts() {
        let help = help_text();
        for flag in [
            "--groups",
            "--userspec",
            "--skip-chdir",
            "--help",
            "--version",
            "--rootfs",
            "--bind",
            "--mount",
            "--pwd",
            "--cwd",
            "--kernel-release",
            "--root-id",
            "--change-id",
            "-R",
            "-S",
            "--verbose",
            "--about",
            "--usage",
            "--backend",
        ] {
            assert!(
                help.contains(flag),
                "{flag} is accepted but not documented in --help"
            );
        }
    }

    #[test]
    fn help_does_not_advertise_a_wsl_backend() {
        assert!(!help_text().to_lowercase().contains("wsl"));
    }

    #[test]
    fn help_states_the_chroot_default_command_rule() {
        assert!(help_text().contains("/bin/sh -i"));
    }
}
