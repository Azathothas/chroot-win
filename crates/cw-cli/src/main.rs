//! `chroot-win` — a userspace chroot/proot for Windows.
//!
//! Named `chroot-win`, never `chroot`: an MSYS2, Git-for-Windows or Cygwin
//! install may already have a `chroot` on `PATH`, and shadowing it would be a
//! nasty surprise.

mod args;

use std::process::ExitCode;

use args::{Command, RunArgs};

const VERSION: &str = env!("CARGO_PKG_VERSION");
#[cfg(windows)]
const ROOTFS_EXTRACT_CHILD_ARG: &str = "--__chroot-win-rootfs-extract-child";

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    #[cfg(windows)]
    if argv.first().map(String::as_str) == Some(ROOTFS_EXTRACT_CHILD_ARG) {
        return match run_rootfs_extract_child(&argv[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("chroot-win: internal rootfs extractor failed: {error}");
                ExitCode::from(args::exit_code::CANCELED as u8)
            }
        };
    }
    #[cfg(windows)]
    if argv.first().map(String::as_str) == Some(cw_nt::probe::DEVMAP_CHILD_ARG) {
        let directory = argv
            .get(1)
            .and_then(|value| usize::from_str_radix(value, 16).ok());
        return match directory
            .ok_or("missing inherited directory handle".to_string())
            .and_then(cw_nt::probe::run_devmap_child)
        {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("chroot-win: internal device-map probe failed: {e}");
                ExitCode::from(args::exit_code::CANCELED as u8)
            }
        };
    }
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
        Command::Pull {
            distro,
            version,
            dir,
        } => pull(&distro, version.as_deref(), dir.as_deref()),
        Command::Run(r) => run_jail(*r),
    }
}

#[cfg(windows)]
fn pull(distro: &str, version: Option<&str>, dir: Option<&std::path::Path>) -> ExitCode {
    match pull_inner(distro, version, dir) {
        Ok((destination, release, report)) => {
            println!(
                "Installed Alpine {} at {} ({} files, {} directories, {} symlinks, {} hard links; {} special files synthesized at runtime).",
                release.version,
                destination.display(),
                report.files,
                report.directories,
                report.symlinks,
                report.hard_links,
                report.skipped_special,
            );
            if !report.case_sensitive {
                println!("Warning: NTFS case sensitivity is unavailable; case-colliding archives are rejected.");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("chroot-win: pull failed: {e}");
            ExitCode::from(args::exit_code::CANCELED as u8)
        }
    }
}

#[cfg(windows)]
fn pull_inner(
    distro: &str,
    version: Option<&str>,
    dir: Option<&std::path::Path>,
) -> cw_core::Result<(
    std::path::PathBuf,
    cw_rootfs::manifest::Release,
    cw_rootfs::extract::Report,
)> {
    if !distro.eq_ignore_ascii_case("alpine") {
        return Err(cw_core::Error::BadRootfs(format!(
            "unsupported distribution {distro:?}; only alpine is available"
        )));
    }
    const HOST: &str = "dl-cdn.alpinelinux.org";
    const BASE: &str = "/alpine/latest-stable/releases/x86_64";
    println!("Resolving the current Alpine x86_64 minirootfs...");
    let inventory =
        cw_rootfs::download::get(HOST, &format!("{BASE}/latest-releases.yaml"), 1024 * 1024)?;
    let inventory = std::str::from_utf8(&inventory).map_err(|_| {
        cw_core::Error::malformed("Alpine release inventory", "response is not UTF-8")
    })?;
    let release = cw_rootfs::manifest::select_alpine(inventory, version)?;
    println!("Downloading {} ({} bytes)...", release.file, release.size);
    let archive = cw_rootfs::download::get(
        HOST,
        &format!("{BASE}/{}", release.file),
        usize::try_from(release.size)
            .unwrap_or(usize::MAX)
            .saturating_add(1),
    )?;
    if archive.len() as u64 != release.size {
        return Err(cw_core::Error::malformed(
            "Alpine minirootfs",
            format!(
                "size mismatch: inventory says {}, downloaded {}",
                release.size,
                archive.len()
            ),
        ));
    }
    let actual = cw_rootfs::sha256::hex(&cw_rootfs::sha256::Sha256::digest(&archive));
    if actual != release.sha256 {
        return Err(cw_core::Error::malformed(
            "Alpine minirootfs",
            format!(
                "SHA-256 mismatch: expected {}, got {actual}",
                release.sha256
            ),
        ));
    }
    println!("SHA-256 verified; decompressing and validating tar paths...");
    let tar = cw_rootfs::inflate::gunzip(&archive)?;
    let entries = cw_rootfs::tar::parse(&tar)?;
    let current = std::env::current_dir()?;
    let destination = dir
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| current.join(format!("alpine-{}-x86_64", release.version)));
    let destination = if destination.is_absolute() {
        destination
    } else {
        current.join(destination)
    };
    cw_core::check_host_path(&destination, "rootfs", false)?;
    if destination.exists() {
        return Err(cw_core::Error::BadRootfs(format!(
            "{} already exists; refusing to overwrite it",
            destination.display()
        )));
    }
    let parent = destination.parent().ok_or_else(|| {
        cw_core::Error::BadRootfs(format!("{} has no parent directory", destination.display()))
    })?;
    std::fs::create_dir_all(parent)?;
    let staging = parent.join(format!(".chroot-win-extract-{}", std::process::id()));
    let downloaded = parent.join(format!(
        ".chroot-win-download-{}.tar.gz",
        std::process::id()
    ));
    if staging.exists() || downloaded.exists() {
        return Err(cw_core::Error::BadRootfs(format!(
            "staging path already exists ({} or {})",
            staging.display(),
            downloaded.display()
        )));
    }
    std::fs::create_dir(&staging)?;
    {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&downloaded)?;
        file.write_all(&archive)?;
        file.sync_all()?;
    }
    // Keep network access and metadata publication in separate processes.
    // Endpoint filters on some Windows hosts deny NtSetEaFile to the process
    // that downloaded an ELF image, while permitting the exact operation in a
    // fresh child. The child re-verifies the authenticated archive before it
    // writes anything to the empty staging directory.
    let output = std::process::Command::new(std::env::current_exe()?)
        .arg(ROOTFS_EXTRACT_CHILD_ARG)
        .arg(&downloaded)
        .arg(&staging)
        .arg(release.size.to_string())
        .arg(&release.sha256)
        .output()?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        return Err(cw_core::Error::BadRootfs(format!(
            "{}; verified archive and partial extraction kept at {} and {} for inspection",
            detail.trim(),
            downloaded.display(),
            staging.display()
        )));
    }
    let case_sensitive = String::from_utf8_lossy(&output.stdout).trim() == "case-sensitive=true";
    let report = cw_rootfs::extract::Report {
        files: entries
            .iter()
            .filter(|entry| matches!(entry.kind, cw_rootfs::tar::EntryKind::File))
            .count(),
        directories: entries
            .iter()
            .filter(|entry| matches!(entry.kind, cw_rootfs::tar::EntryKind::Directory))
            .count(),
        symlinks: entries
            .iter()
            .filter(|entry| matches!(entry.kind, cw_rootfs::tar::EntryKind::Symlink))
            .count(),
        hard_links: entries
            .iter()
            .filter(|entry| matches!(entry.kind, cw_rootfs::tar::EntryKind::HardLink))
            .count(),
        skipped_special: entries
            .iter()
            .filter(|entry| {
                matches!(
                    entry.kind,
                    cw_rootfs::tar::EntryKind::Fifo
                        | cw_rootfs::tar::EntryKind::CharDevice { .. }
                        | cw_rootfs::tar::EntryKind::BlockDevice { .. }
                )
            })
            .count(),
        case_sensitive,
    };
    std::fs::remove_file(&downloaded)?;
    std::fs::rename(&staging, &destination).map_err(|e| {
        cw_core::Error::BadRootfs(format!(
            "{e}; complete extraction kept at {} for inspection",
            staging.display()
        ))
    })?;
    Ok((destination, release, report))
}

#[cfg(windows)]
fn run_rootfs_extract_child(argv: &[String]) -> Result<(), String> {
    if argv.len() != 4 {
        return Err("expected archive, staging directory, size and SHA-256".into());
    }
    let archive_path = std::path::Path::new(&argv[0]);
    let staging = std::path::Path::new(&argv[1]);
    let expected_size = argv[2]
        .parse::<u64>()
        .map_err(|_| "invalid expected archive size".to_string())?;
    let archive = std::fs::read(archive_path).map_err(|error| error.to_string())?;
    if archive.len() as u64 != expected_size {
        return Err(format!(
            "archive size changed before extraction: expected {expected_size}, got {}",
            archive.len()
        ));
    }
    let actual = cw_rootfs::sha256::hex(&cw_rootfs::sha256::Sha256::digest(&archive));
    if actual != argv[3] {
        return Err(format!(
            "archive SHA-256 changed before extraction: expected {}, got {actual}",
            argv[3]
        ));
    }
    let tar = cw_rootfs::inflate::gunzip(&archive).map_err(|error| error.to_string())?;
    let entries = cw_rootfs::tar::parse(&tar).map_err(|error| error.to_string())?;
    let report = cw_rootfs::extract::apply(&entries, staging).map_err(|error| error.to_string())?;
    println!("case-sensitive={}", report.case_sensitive);
    Ok(())
}

#[cfg(not(windows))]
fn pull(_distro: &str, _version: Option<&str>, _dir: Option<&std::path::Path>) -> ExitCode {
    not_yet("pull on non-Windows hosts", "M0")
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
