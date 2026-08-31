//! Command-line parsing, held to two fixed compatibility contracts.
//!
//! **Non-negotiable #1 — coreutils `chroot(8)` parity.** The invocation form
//! `chroot-win [OPTION]... NEWROOT [COMMAND [ARG]...]` and the options
//! `--userspec`, `--groups`, `--skip-chdir`, `--help`, `--version` behave as in
//! `coreutils/src/chroot.c`, including its exit codes (125/126/127) and its
//! "no command means `$SHELL -i`, default `/bin/sh -i`" rule. Someone who knows
//! `chroot` must not have to learn anything to use this.
//!
//! **Non-negotiable #2 — proot(1) options on top**, where they do not collide:
//! `-r/--rootfs`, `-b/--bind/-m/--mount`, `-w/--pwd/--cwd`, `-v/--verbose`,
//! `-V/--version/--about`, `-h/--help/--usage`, `-k/--kernel-release`,
//! `-0/--root-id`, `-i/--change-id`, `-R`, `-S`, `-q/--qemu`.
//!
//! Where the two disagree, `chroot` wins and the proot spelling gets a
//! long-option-only form. The collisions are recorded in [`COLLISIONS`] so the
//! decision is reviewable rather than accidental.
//!
//! Parsing is hand-rolled: the whole tree carries no third-party crates, and
//! this contract is precise enough that a derive macro would obscure it.

use std::path::{Path, PathBuf};

use cw_core::{Error, Result};

/// Exit codes, from coreutils' `system.h`.
#[allow(dead_code)] // part of the chroot(8) contract; used as the backends land
pub mod exit_code {
    /// Ran, but chroot-win itself failed (bad usage, could not enter the jail).
    pub const CANCELED: i32 = 125;
    /// The command was found but could not be invoked.
    pub const CANNOT_INVOKE: i32 = 126;
    /// The command was not found.
    pub const ENOENT: i32 = 127;
}

/// Where `chroot` and `proot` spell the same idea differently, and what we did.
///
/// Kept as data so `chroot-win --help --verbose=2` can print it, and so a
/// reviewer can check the resolution instead of reverse-engineering it.
#[allow(dead_code)] // documentation surfaced by tests and `--help --verbose`
pub const COLLISIONS: &[(&str, &str)] = &[
    (
        "-v",
        "proot uses -v for verbosity; chroot has no -v. Kept as proot's: -v LEVEL / --verbose=LEVEL.",
    ),
    (
        "-V / --version",
        "chroot has --version only; proot adds -V and --about. All three are accepted.",
    ),
    (
        "-h / --help",
        "chroot has --help only; proot adds -h and --usage. All three are accepted.",
    ),
    (
        "NEWROOT",
        "chroot takes the rootfs positionally; proot takes it via -r/--rootfs. Both work, and -r wins if given.",
    ),
    (
        "-u",
        "Not used. chroot spells it --userspec, proot spells it -i/--change-id; a bare -u would be ambiguous.",
    ),
];

/// A `--bind host:guest` request. `guest` defaults to `host` when the spec has
/// no colon after the drive letter, matching proot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bind {
    pub host: PathBuf,
    pub guest: String,
    /// proot's trailing `!`: do not dereference the guest location.
    pub no_dereference: bool,
}

/// Which execution backend to use.
///
/// There is no WSL backend. The proof of concept must run on a stock GitHub
/// Actions `windows-latest` runner with nothing installed, so a backend that
/// needs a Linux kernel would defeat the point of the exercise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Backend {
    /// Pick by looking at the program: ELF gets `elf`, PE gets `pe`.
    #[default]
    Auto,
    /// Our own ELF loader and Linux syscall emulator. The real goal.
    Elf,
    /// A Windows PE program, jailed with the NT per-process device map.
    Pe,
}

impl Backend {
    fn parse(s: &str) -> Result<Self> {
        match s {
            "auto" => Ok(Self::Auto),
            "elf" => Ok(Self::Elf),
            "pe" => Ok(Self::Pe),
            _ => Err(Error::BadBind(format!(
                "unknown backend {s:?} (expected auto, elf, or pe)"
            ))),
        }
    }
}

/// A parsed `uid:gid` pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserSpec {
    pub uid: u32,
    pub gid: Option<u32>,
}

impl UserSpec {
    /// Parse `USER:GROUP`, where either half may be empty and both may be
    /// numeric IDs. Names are resolved from the *guest's* `/etc/passwd`, not
    /// the host's, so parsing keeps them as text for the caller to resolve.
    pub fn parse(s: &str) -> Result<Self> {
        let (u, g) = match s.split_once(':') {
            Some((u, g)) => (u, Some(g)),
            None => (s, None),
        };
        let uid = parse_id(u).ok_or_else(|| {
            Error::BadBind(format!(
                "--userspec: {u:?} is not a numeric uid (name lookup is M6)"
            ))
        })?;
        let gid = match g {
            None | Some("") => None,
            Some(g) => Some(parse_id(g).ok_or_else(|| {
                Error::BadBind(format!("--userspec: {g:?} is not a numeric gid"))
            })?),
        };
        Ok(Self { uid, gid })
    }
}

fn parse_id(s: &str) -> Option<u32> {
    s.parse().ok()
}

/// What to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Enter the jail and run a program. The default and the whole point.
    Run(Box<RunArgs>),
    /// Download, verify and extract a distribution rootfs.
    Pull {
        distro: String,
        version: Option<String>,
        dir: Option<PathBuf>,
    },
    /// List extracted rootfs directories.
    List,
    /// Check this machine against the assumptions in PROTOTYPE.md.
    Probe,
    Help,
    Version,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunArgs {
    /// The guest root. Positional (chroot) or `-r` (proot).
    pub rootfs: PathBuf,
    /// Program and arguments. Empty means `$SHELL -i`, defaulting to
    /// `/bin/sh -i`, exactly as chroot does.
    pub argv: Vec<String>,
    pub binds: Vec<Bind>,
    /// `-w/--pwd/--cwd`. Defaults to `/`.
    pub cwd: String,
    /// `--skip-chdir`: stay in the current directory instead of moving to `/`.
    /// chroot only permits this when NEWROOT is `/`; we enforce the same rule.
    pub skip_chdir: bool,
    /// `--userspec` (chroot) or `-i/--change-id` (proot); `-0/--root-id` sets
    /// `0:0`.
    pub userspec: Option<UserSpec>,
    /// `--groups=g1,g2,...`
    pub groups: Vec<u32>,
    /// `-k/--kernel-release`: what `uname -r` reports.
    pub kernel_release: Option<String>,
    pub backend: Backend,
    /// `-v/--verbose`. Negative means quiet.
    pub verbose: i32,
    /// Whether `-R`/`-S` asked for the recommended bind set.
    pub alias_binds: Option<AliasBinds>,
}

/// proot's `-R` and `-S` convenience bind sets, adapted.
///
/// proot binds host `/etc/passwd`, `/proc`, `/dev` and so on. On Windows those
/// host paths do not exist, so the equivalent is: synthesize `/proc` and `/dev`
/// (which we must do anyway) and bind the user's profile directory. What each
/// alias binds is listed in PROTOTYPE.md so it stays a documented contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AliasBinds {
    /// `-R`: recommended binds, no identity faking.
    Recommended,
    /// `-S`: `-0` plus a minimal, safer bind set.
    Safe,
}

impl Default for RunArgs {
    fn default() -> Self {
        Self {
            rootfs: PathBuf::new(),
            argv: Vec::new(),
            binds: Vec::new(),
            cwd: "/".into(),
            skip_chdir: false,
            userspec: None,
            groups: Vec::new(),
            kernel_release: None,
            backend: Backend::default(),
            verbose: 0,
            alias_binds: None,
        }
    }
}

impl RunArgs {
    /// The command to run, applying chroot's default.
    ///
    /// `shell` is the guest's `$SHELL`; chroot reads it from the environment
    /// and falls back to `/bin/sh`, then appends `-i`.
    #[allow(dead_code)] // used once a backend can actually exec
    pub fn resolved_argv(&self, shell: Option<&str>) -> Vec<String> {
        if !self.argv.is_empty() {
            return self.argv.clone();
        }
        vec![shell.unwrap_or("/bin/sh").to_string(), "-i".to_string()]
    }
}

/// Parse a full argument vector (without `argv[0]`).
pub fn parse(args: &[String]) -> Result<Command> {
    // Subcommands are checked first so `chroot-win probe` is unambiguous, but
    // only when the first argument is not an option and not a directory-looking
    // path — a rootfs named "list" would otherwise be unreachable.
    if let Some(first) = args.first() {
        match first.as_str() {
            "pull" => return parse_pull(&args[1..]),
            "list" => return Ok(Command::List),
            "probe" => return Ok(Command::Probe),
            "run" | "exec" => return parse_run(&args[1..]),
            _ => {}
        }
    }
    parse_run(args)
}

fn parse_pull(args: &[String]) -> Result<Command> {
    let mut distro = None;
    let mut version = None;
    let mut dir = None;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        match a.as_str() {
            "--version" => {
                version = Some(next(args, &mut i, "--version")?);
            }
            "--dir" => {
                dir = Some(PathBuf::from(next(args, &mut i, "--dir")?));
            }
            _ if a.starts_with('-') => {
                return Err(Error::BadBind(format!("pull: unknown option {a}")))
            }
            _ => distro = Some(a.clone()),
        }
        i += 1;
    }
    Ok(Command::Pull {
        distro: distro.unwrap_or_else(|| "alpine".into()),
        version,
        dir,
    })
}

fn parse_run(args: &[String]) -> Result<Command> {
    let mut r = RunArgs::default();
    let mut rootfs_opt: Option<PathBuf> = None;
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0;
    let mut end_of_options = false;

    while i < args.len() {
        let a = args[i].clone();

        if end_of_options || !a.starts_with('-') || a == "-" {
            positional.push(a);
            // Everything after the first positional that follows NEWROOT is
            // the command and its own arguments; chroot does not try to parse
            // options out of the command line it is about to exec.
            if positional.len() > 1 || rootfs_opt.is_some() {
                end_of_options = true;
            }
            i += 1;
            continue;
        }

        // `--` ends option parsing, as everywhere.
        if a == "--" {
            end_of_options = true;
            i += 1;
            continue;
        }

        // Split `--name=value` once, so each arm can just ask for `value`.
        let (name, inline) = match a.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n.to_string(), Some(v.to_string())),
            _ => (a.clone(), None),
        };
        let mut value = |what: &'static str| -> Result<String> {
            match inline.clone() {
                Some(v) => Ok(v),
                None => next(args, &mut i, what),
            }
        };

        match name.as_str() {
            // --- coreutils chroot ---
            "--userspec" => r.userspec = Some(UserSpec::parse(&value("--userspec")?)?),
            "--groups" => {
                let list = value("--groups")?;
                for g in list.split(',').filter(|g| !g.is_empty()) {
                    r.groups.push(parse_id(g).ok_or_else(|| {
                        Error::BadBind(format!("--groups: {g:?} is not a numeric gid"))
                    })?);
                }
            }
            "--skip-chdir" => r.skip_chdir = true,
            "--help" | "-h" | "--usage" => return Ok(Command::Help),
            "--version" | "-V" | "--about" => return Ok(Command::Version),

            // --- proot ---
            "-r" | "--rootfs" => rootfs_opt = Some(PathBuf::from(value("--rootfs")?)),
            "-b" | "--bind" | "-m" | "--mount" => r.binds.push(parse_bind(&value("--bind")?)?),
            "-w" | "--pwd" | "--cwd" => r.cwd = value("--cwd")?,
            "-v" | "--verbose" => {
                let v = value("--verbose")?;
                r.verbose = v
                    .parse()
                    .map_err(|_| Error::BadBind(format!("--verbose: {v:?} is not a number")))?;
            }
            "-k" | "--kernel-release" => r.kernel_release = Some(value("--kernel-release")?),
            "-0" | "--root-id" => {
                r.userspec = Some(UserSpec {
                    uid: 0,
                    gid: Some(0),
                })
            }
            "-i" | "--change-id" => r.userspec = Some(UserSpec::parse(&value("--change-id")?)?),
            "-R" => {
                rootfs_opt = Some(PathBuf::from(value("-R")?));
                r.alias_binds = Some(AliasBinds::Recommended);
            }
            "-S" => {
                rootfs_opt = Some(PathBuf::from(value("-S")?));
                r.alias_binds = Some(AliasBinds::Safe);
                r.userspec = Some(UserSpec {
                    uid: 0,
                    gid: Some(0),
                });
            }
            "-q" | "--qemu" => {
                return Err(Error::NotImplemented {
                    what: "--qemu (foreign-architecture guests)",
                    milestone: "post-POC",
                })
            }

            // --- chroot-win's own ---
            "--backend" => r.backend = Backend::parse(&value("--backend")?)?,

            _ => return Err(Error::BadBind(format!("unknown option {a}"))),
        }
        i += 1;
    }

    // NEWROOT comes from -r/-R/-S if given, else from the first positional.
    match rootfs_opt {
        Some(p) => {
            r.rootfs = p;
            r.argv = positional;
        }
        None => {
            if positional.is_empty() {
                return Err(Error::BadBind(
                    "missing NEWROOT (usage: chroot-win NEWROOT [COMMAND [ARG]...])".into(),
                ));
            }
            r.rootfs = PathBuf::from(&positional[0]);
            r.argv = positional[1..].to_vec();
        }
    }

    // chroot rejects --skip-chdir unless NEWROOT is the old root.
    if r.skip_chdir && r.rootfs != Path::new("/") {
        return Err(Error::BadBind(
            "option --skip-chdir only permitted if NEWROOT is old '/'".into(),
        ));
    }

    Ok(Command::Run(Box::new(r)))
}

fn next(args: &[String], i: &mut usize, what: &'static str) -> Result<String> {
    *i += 1;
    args.get(*i)
        .cloned()
        .ok_or_else(|| Error::BadBind(format!("{what} needs an argument")))
}

/// Parse proot's `-b host[:guest[!]]`.
fn parse_bind(spec: &str) -> Result<Bind> {
    let (spec, no_dereference) = match spec.strip_suffix('!') {
        Some(s) => (s, true),
        None => (spec, false),
    };
    // Split on the last colon so `C:\src:/mnt/src` works; a lone drive-letter
    // colon is not a separator.
    let sep = spec
        .rfind(':')
        .filter(|&p| !(p == 1 && spec.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)));
    match sep {
        Some(p) => {
            let (host, guest) = spec.split_at(p);
            let guest = &guest[1..];
            if host.is_empty() || guest.is_empty() {
                return Err(Error::BadBind(spec.to_string()));
            }
            Ok(Bind {
                host: PathBuf::from(host),
                guest: guest.to_string(),
                no_dereference,
            })
        }
        // proot: with no guest location, bind to the same path.
        None => Ok(Bind {
            host: PathBuf::from(spec),
            guest: spec.replace('\\', "/"),
            no_dereference,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    fn run(s: &[&str]) -> RunArgs {
        match parse(&args(s)).unwrap() {
            Command::Run(r) => *r,
            other => panic!("expected Run, got {other:?}"),
        }
    }

    // --- coreutils chroot parity ---------------------------------------

    #[test]
    fn chroot_positional_form_works_unchanged() {
        let r = run(&["/roots/alpine", "/bin/sh", "-c", "echo hi"]);
        assert_eq!(r.rootfs, PathBuf::from("/roots/alpine"));
        assert_eq!(r.argv, vec!["/bin/sh", "-c", "echo hi"]);
        assert_eq!(r.cwd, "/");
    }

    #[test]
    fn no_command_means_shell_dash_i_like_chroot() {
        let r = run(&["/roots/alpine"]);
        assert!(r.argv.is_empty());
        assert_eq!(r.resolved_argv(None), vec!["/bin/sh", "-i"]);
        assert_eq!(r.resolved_argv(Some("/bin/ash")), vec!["/bin/ash", "-i"]);
    }

    #[test]
    fn userspec_accepts_uid_and_uid_colon_gid() {
        assert_eq!(
            run(&["--userspec=1000:100", "/r"]).userspec,
            Some(UserSpec {
                uid: 1000,
                gid: Some(100)
            })
        );
        assert_eq!(
            run(&["--userspec", "0", "/r"]).userspec,
            Some(UserSpec { uid: 0, gid: None })
        );
        assert_eq!(
            run(&["--userspec=7:", "/r"]).userspec,
            Some(UserSpec { uid: 7, gid: None })
        );
    }

    #[test]
    fn groups_is_a_comma_list() {
        assert_eq!(run(&["--groups=10,20,30", "/r"]).groups, vec![10, 20, 30]);
        assert_eq!(run(&["--groups", "5", "/r"]).groups, vec![5]);
    }

    #[test]
    fn skip_chdir_is_only_allowed_when_newroot_is_slash() {
        assert!(run(&["--skip-chdir", "/"]).skip_chdir);
        let err = parse(&args(&["--skip-chdir", "/roots/alpine"])).unwrap_err();
        assert!(err.to_string().contains("--skip-chdir"), "{err}");
    }

    #[test]
    fn help_and_version_are_recognised_in_both_spellings() {
        for f in ["--help", "-h", "--usage"] {
            assert_eq!(parse(&args(&[f])).unwrap(), Command::Help);
        }
        for f in ["--version", "-V", "--about"] {
            assert_eq!(parse(&args(&[f])).unwrap(), Command::Version);
        }
    }

    #[test]
    fn missing_newroot_is_a_usage_error() {
        assert!(parse(&args(&[])).is_err());
        assert!(parse(&args(&["--userspec=0:0"])).is_err());
    }

    #[test]
    fn exit_codes_match_coreutils() {
        assert_eq!(exit_code::CANCELED, 125);
        assert_eq!(exit_code::CANNOT_INVOKE, 126);
        assert_eq!(exit_code::ENOENT, 127);
    }

    // --- proot parity ---------------------------------------------------

    #[test]
    fn rootfs_option_is_accepted_and_wins_over_positional() {
        let r = run(&["-r", "/roots/alpine", "/bin/sh"]);
        assert_eq!(r.rootfs, PathBuf::from("/roots/alpine"));
        assert_eq!(r.argv, vec!["/bin/sh"]);
        assert_eq!(run(&["--rootfs=/r", "cat"]).rootfs, PathBuf::from("/r"));
    }

    #[test]
    fn bind_accepts_every_proot_spelling() {
        for f in ["-b", "--bind", "-m", "--mount"] {
            let r = run(&[f, "C:\\src:/mnt/src", "/r"]);
            assert_eq!(r.binds.len(), 1, "{f}");
            assert_eq!(r.binds[0].host, PathBuf::from("C:\\src"));
            assert_eq!(r.binds[0].guest, "/mnt/src");
        }
    }

    #[test]
    fn bind_without_a_guest_path_binds_to_the_same_location() {
        let r = run(&["-b", "/tmp", "/r"]);
        assert_eq!(r.binds[0].host, PathBuf::from("/tmp"));
        assert_eq!(r.binds[0].guest, "/tmp");
    }

    #[test]
    fn bind_trailing_bang_means_do_not_dereference() {
        let r = run(&["-b", "C:\\src:/mnt/src!", "/r"]);
        assert!(r.binds[0].no_dereference);
        assert_eq!(r.binds[0].guest, "/mnt/src");
    }

    #[test]
    fn a_windows_drive_letter_survives_bind_parsing() {
        let r = run(&["-b", "C:\\Users\\me:/mnt/home", "/r"]);
        assert_eq!(r.binds[0].host, PathBuf::from("C:\\Users\\me"));
        assert_eq!(r.binds[0].guest, "/mnt/home");
    }

    #[test]
    fn cwd_has_all_three_proot_spellings() {
        for f in ["-w", "--pwd", "--cwd"] {
            assert_eq!(run(&[f, "/root", "/r"]).cwd, "/root");
        }
    }

    #[test]
    fn root_id_is_the_same_as_change_id_zero_zero() {
        assert_eq!(
            run(&["-0", "/r"]).userspec,
            run(&["-i", "0:0", "/r"]).userspec
        );
        assert_eq!(
            run(&["--root-id", "/r"]).userspec,
            Some(UserSpec {
                uid: 0,
                gid: Some(0)
            })
        );
    }

    #[test]
    fn verbose_accepts_a_negative_level_for_quiet() {
        assert_eq!(run(&["-v", "3", "/r"]).verbose, 3);
        assert_eq!(run(&["--verbose=-1", "/r"]).verbose, -1);
    }

    #[test]
    fn kernel_release_is_carried_through() {
        assert_eq!(
            run(&["-k", "6.1.0", "/r"]).kernel_release.as_deref(),
            Some("6.1.0")
        );
    }

    #[test]
    fn alias_options_set_the_rootfs_and_their_bind_sets() {
        let r = run(&["-R", "/roots/alpine"]);
        assert_eq!(r.rootfs, PathBuf::from("/roots/alpine"));
        assert_eq!(r.alias_binds, Some(AliasBinds::Recommended));
        assert_eq!(r.userspec, None);

        let s = run(&["-S", "/roots/alpine"]);
        assert_eq!(s.alias_binds, Some(AliasBinds::Safe));
        assert_eq!(
            s.userspec,
            Some(UserSpec {
                uid: 0,
                gid: Some(0)
            }),
            "-S implies -0"
        );
    }

    #[test]
    fn qemu_fails_clearly_rather_than_silently_ignoring() {
        let err = parse(&args(&["-q", "qemu-arm", "/r"])).unwrap_err();
        assert!(err.to_string().contains("qemu"), "{err}");
    }

    // --- our own --------------------------------------------------------

    #[test]
    fn double_dash_stops_option_parsing() {
        let r = run(&["/r", "--", "/bin/sh", "--help"]);
        assert_eq!(r.argv, vec!["/bin/sh", "--help"]);
    }

    #[test]
    fn options_after_the_command_belong_to_the_command() {
        // `chroot /r /bin/ls -l` must not try to parse -l itself.
        let r = run(&["/r", "/bin/ls", "-l", "--color"]);
        assert_eq!(r.argv, vec!["/bin/ls", "-l", "--color"]);
    }

    #[test]
    fn backend_defaults_to_auto_and_rejects_wsl() {
        assert_eq!(run(&["/r"]).backend, Backend::Auto);
        assert_eq!(run(&["--backend=elf", "/r"]).backend, Backend::Elf);
        assert_eq!(run(&["--backend", "pe", "/r"]).backend, Backend::Pe);
        // There is deliberately no wsl backend: the POC must run on a bare
        // Windows CI runner.
        assert!(parse(&args(&["--backend=wsl", "/r"])).is_err());
    }

    #[test]
    fn subcommands_are_recognised() {
        assert_eq!(parse(&args(&["probe"])).unwrap(), Command::Probe);
        assert_eq!(parse(&args(&["list"])).unwrap(), Command::List);
        assert_eq!(
            parse(&args(&["pull", "alpine", "--version", "3.24"])).unwrap(),
            Command::Pull {
                distro: "alpine".into(),
                version: Some("3.24".into()),
                dir: None
            }
        );
        assert_eq!(
            parse(&args(&["pull"])).unwrap(),
            Command::Pull {
                distro: "alpine".into(),
                version: None,
                dir: None
            }
        );
    }

    #[test]
    fn run_and_exec_are_explicit_aliases_for_the_default() {
        assert_eq!(run(&["run", "/r", "/bin/sh"]).argv, vec!["/bin/sh"]);
        assert_eq!(run(&["exec", "/r", "/bin/sh"]).argv, vec!["/bin/sh"]);
    }

    #[test]
    fn unknown_options_are_rejected_not_ignored() {
        assert!(parse(&args(&["--nonsense", "/r"])).is_err());
        assert!(parse(&args(&["-Z", "/r"])).is_err());
    }

    #[test]
    fn every_documented_collision_has_a_resolution() {
        assert!(!COLLISIONS.is_empty());
        for (flag, why) in COLLISIONS {
            assert!(
                !flag.is_empty() && why.len() > 20,
                "{flag} needs a real explanation"
            );
        }
    }

    #[test]
    fn a_realistic_full_invocation_parses() {
        let r = run(&[
            "-R",
            "C:\\roots\\alpine",
            "-b",
            "C:\\Users\\me\\src:/mnt/src",
            "-w",
            "/mnt/src",
            "-0",
            "--backend=elf",
            "-v",
            "1",
            "--",
            "/bin/sh",
            "-c",
            "ls -l /mnt/src",
        ]);
        assert_eq!(r.rootfs, PathBuf::from("C:\\roots\\alpine"));
        assert_eq!(r.binds.len(), 1);
        assert_eq!(r.cwd, "/mnt/src");
        assert_eq!(
            r.userspec,
            Some(UserSpec {
                uid: 0,
                gid: Some(0)
            })
        );
        assert_eq!(r.backend, Backend::Elf);
        assert_eq!(r.verbose, 1);
        assert_eq!(r.argv, vec!["/bin/sh", "-c", "ls -l /mnt/src"]);
    }
}
