# chroot-win — a true, userspace `chroot`/`proot` for Windows

> **Standalone document.** An implementing agent needs nothing else: no prior
> conversation, no external reading. Everything required to continue the work is
> here or in the tree it describes. Prior art it draws on is stripped down in
> [`./reference_attachments/`](./reference_attachments/README.md).
>
> **Status:** M0 rootfs download/extraction and M3's portable static-ELF
> foundation are complete. M4 is actively interpreting a real authenticated
> Alpine BusyBox; the PE device-map prerequisite still fails its behavioral
> probe and must not be represented as working. See §12 for what exists, §13
> for the exact next instruction, and `CURRENT_PR.md` for the live PR handoff.
>
> **License:** `0BSD` for everything in this repository. No copied third-party
> code, no third-party crates.

---

## 0. Non-negotiable goals

These are requirements, not preferences. A change that breaks one of them is
wrong even if it is otherwise an improvement.

1. **Feature and CLI-flag parity with coreutils `chroot(8)`.** Anyone (human or
   agent) who knows `chroot` must not have to learn anything new. Same
   invocation shape, same flags, same defaults, same exit codes. Reference:
   `coreutils/src/chroot.c`. Encoded and tested in
   `crates/cw-cli/src/args.rs`; contract in §4.
2. **Extended features and flags from `proot(1)`**, wherever they do not collide
   with `chroot`'s own. Reference: `termux/proot`, `doc/proot/manual.txt`.
   Collisions are resolved in favour of `chroot` and recorded in
   `args::COLLISIONS`, so the decision is reviewable rather than accidental.
3. **Basic safety.** A careless agent running `rm -rf /` inside the jail must
   not damage the host. This is a seatbelt, not enterprise security — see §7 for
   exactly what it does and does not stop.
4. **Everything in userspace.** No kernel driver, no filesystem filter, no
   service, no administrator rights. The tool must be a single portable
   executable that runs anywhere Windows runs.
5. **The CLI is called `chroot-win`.** Never `chroot`: MSYS2, Cygwin and
   Git-for-Windows may already put a `chroot` on `PATH`, and shadowing it would
   be a nasty surprise.
6. **The proof of concept ends with the Alpine showcase running on GitHub's
   `windows-latest` CI runner** — a stock runner, with nothing installed.
   **There is therefore no WSL backend, and no dependency on WSL, WinFSP,
   Podman, Docker, MSYS2, or QEMU.** Anything that cannot run on a bare runner
   is out of scope, however convenient it would be locally.

A consequence worth stating plainly, because it sets the schedule: goal 6 means
the *only* way to run Alpine's binaries is our own ELF loader and Linux syscall
emulator. That is the bulk of the work (§6). It is buildable — WSL1, proot,
blink and HelloElf all prove it — but it is a personality layer, not a weekend
project. §11 sequences it so that useful, testable milestones land early.

---

## 1. What "true chroot/proot on Windows" means here

There are **two independent problems** inside "chroot for Windows", and
conflating them is what sinks most attempts.

**Problem 1 — filesystem rooting.** Make a process treat directory `X` as `/`.
The intended Windows mechanism is the NT object manager's per-process **device
map** (§5), with zero drivers. The object directory and map are observable on
the current host, but a behavioral child test showed that ordinary
`CreateFileW` still reached the host path. The present mechanism is therefore a
failed prerequisite, not a working backend.

**Problem 2 — executing the guest's binaries.** Alpine's rootfs contains Linux
ELF executables linked against musl. Windows cannot run ELF. On Linux,
`chroot`/`proot` never had this problem because the host *is* Linux. Given goal
6, the only answer is a usermode ELF loader plus a Linux syscall emulator (§6).

The two problems map onto two backends, and they are genuinely different tools:

| Backend | Rooting mechanism | Runs | Confinement |
|---|---|---|---|
| `pe` | NT per-process device map | Windows PE programs | Intended kernel rooting; currently fails the behavioral prerequisite |
| `elf` | Our own path translator | Linux ELF programs | Total — every guest syscall is our code |

The `elf` backend is the goal, and it is paradoxically the *stronger* jail: a
guest task there makes no NT syscalls at all, so we decide what exists. The `pe`
backend remains worth investigating as a legitimate "chroot for Windows," but
only a passing behavioral probe can validate its rooting primitive.

**Working definition.** A process, and its descendants, for which every
filesystem lookup is confined to and rooted at an extracted Linux rootfs, with
bind mounts and synthetic `/proc` and `/dev`, started from an unprivileged CLI —
matching the observable behaviour of `chroot(8)` and `proot(1)`.

---

## 2. What the reference material actually is

### `reference_attachments/airesoft-chroot/` — "Chroot for Windows" v2.0 (C++)

A working tool (XP … Windows 10) that runs a process with a chosen directory as
its filesystem root, with no kernel driver and no admin rights. It is the proof
that true chroot is possible on stock Windows. Its mechanism is re-derived in
§5, verified against its source.

It has **no explicit OSS license.** Study the techniques; do not paste the code.
Everything in §5 was written from the API descriptions, which is why the Rust in
`crates/cw-nt/` shares no structure with it.

Files that matter: `src/directory.cpp` (the object directory and drive
symlinks), `src/main.cpp` (`RunCommand`: create suspended, set the map, resume),
`src/undeclared.h` (the NT declarations), `src/HelperProcess/` (the child
propagator).

### `reference_attachments/linfs/` — "LinFS" (abandoned Rust toolkit, MIT)

A previous, much larger attempt. Almost all of it — ext4/xfs/btrfs drivers,
WinFSP mounting, a GUI — is out of scope and was stripped. One idea survives:
`linfs-chroot/src/root.rs`, a proot-style path translator. Our
`crates/cw-core/src/root.rs` is a from-scratch rewrite of that idea with the
piece it was missing (symlink resolution, §3) added.

> Read LinFS's own docs as *intent*, not shipped behaviour. Its ELF loader, its
> real WinFSP layer and most of its write paths were never built.

### External prior art worth knowing

| Project | License | Why it matters |
|---|---|---|
| `jart/blink` | ISC | A working, small x86-64 Linux emulator. Proves the interpreter strategy of §6.2 and is a legitimate correctness yardstick. |
| `trungnt2910/HelloElf` | **none** | ELF loader + Zydis-based translation + syscall handler, all usermode. Proves the direct-execution strategy. **No license file: study only, copy nothing.** |
| WSL1 | closed | The existence proof that a Linux personality on the NT kernel works. |
| `proot(1)` | GPL-2.0 | The behavioural spec for goal 2. Read the manual, not the source, to keep the tree cleanly 0BSD. |

---

## 3. The path translator — the "proot" half

`crates/cw-core/src/root.rs`. Every filesystem operation any backend performs
goes through `Root`, which makes it the only place a jail escape can happen.
Three properties, each with tests:

* **`..` cannot escape.** `/../../etc` is `/etc`, always, at any depth.
* **Guest symlinks resolve against the guest root.** A rootfs is full of
  absolute links (`/bin/sh -> /bin/busybox`, `/lib -> /usr/lib`). Handing those
  to `CreateFileW` would follow them to `C:\bin\busybox`. This is the single
  most common chroot-correctness bug, and it is why resolution is an explicit
  component walk rather than a `canonicalize` call.
* **The longest matching bind wins**, so `/mnt` and `/mnt/src` can both be bound
  and the deeper one owns its subtree. `/mnt` must not capture `/mnt-other`.

Resolution is **pure**: it never touches a filesystem. Callers supply a
`LinkReader`, which is what lets the whole algorithm be unit-tested on Linux CI
with a fake link table. `Follow::Final` vs `Follow::NoFinal` mirrors the split
every Linux path syscall makes (`stat` follows, `lstat` does not).

### Synthetic `/proc` and `/dev`

Not yet built; specified here. Back them with memory, never files:

* `/dev/null`, `zero`, `full`, `random`, `urandom`, `tty`, `console`,
  `stdin|stdout|stderr` — special-cased in `open`/`read`/`write`.
* `/proc/self`, `/proc/<pid>`, `/proc/mounts`, `/proc/cpuinfo`, `/proc/meminfo`,
  `/proc/self/exe`, `/proc/self/fd/*`, `/proc/self/maps` — generated on read.

busybox and `apk` poke at several of these. Add them as the POC demands rather
than speculatively.

---

## 4. CLI contract (goals 1, 2, 5)

Implemented and tested in `crates/cw-cli/src/args.rs`. The tests are the
contract; if a flag's behaviour is unclear, the test says what it does.

```
chroot-win [OPTION]... NEWROOT [COMMAND [ARG]...]
chroot-win {pull|list|probe} [OPTION]...
```

**From coreutils `chroot(8)` — must match exactly:**

| Flag | Behaviour |
|---|---|
| `--groups=G_LIST` | supplementary groups, `g1,g2,..,gN` |
| `--userspec=USER:GROUP` | user and group to use |
| `--skip-chdir` | do not `chdir` to `/`; **only permitted when NEWROOT is `/`** |
| `--help`, `--version` | as coreutils |

Plus these behaviours, which are part of parity and are easy to miss:

* No COMMAND means run `"$SHELL" -i`, defaulting to `/bin/sh -i`.
* Exit codes: **125** chroot-win itself failed, **126** COMMAND found but not
  invocable, **127** COMMAND not found.
* Options after COMMAND belong to COMMAND: `chroot-win /r /bin/ls -l` must not
  try to parse `-l`.

**From `proot(1)` — added on top:**

| Flag | Behaviour |
|---|---|
| `-r`, `--rootfs=PATH` | guest root; wins over the positional NEWROOT |
| `-b`, `--bind=SPEC`, `-m`, `--mount=SPEC` | `HOST[:GUEST[!]]`; no GUEST binds to the same path; trailing `!` means do not dereference |
| `-w`, `--pwd=PATH`, `--cwd=PATH` | initial working directory (default `/`) |
| `-k`, `--kernel-release=STR` | what `uname -r` reports |
| `-0`, `--root-id` | appear as root; identical to `-i 0:0` |
| `-i`, `--change-id=UID:GID` | appear as UID:GID |
| `-R PATH` | `-r PATH` plus the recommended binds |
| `-S PATH` | `-0 -r PATH` plus a minimal, safer bind set |
| `-v`, `--verbose=LEVEL` | debug level; negative is quiet |
| `-V`, `--version`, `--about`; `-h`, `--help`, `--usage` | all accepted |

`-q`/`--qemu` parses and fails with a clear message: foreign-architecture guests
are post-POC.

**chroot-win's own:** `--backend={auto,elf,pe}` and `--allow-unsafe-paths` (§7).
**There is deliberately no `wsl` backend** (goal 6); `--backend=wsl` is an error,
and a test asserts it.

`-R` and `-S` need adapting: proot binds host `/etc/passwd`, `/proc`, `/dev`,
`$HOME` and so on, and those host paths do not exist on Windows. The equivalent
is to synthesize `/proc` and `/dev` (§3, needed anyway) and bind the user's
profile *subdirectories*, never the profile root (§7). Whatever each alias binds
must be listed in this document when it is implemented, so it stays a documented
contract rather than a surprise.

---

## 5. The rooting primitive — NT per-process device map (`pe` backend)

`crates/cw-nt/src/devmap.rs`. The construction was re-derived from
`airesoft-chroot`, and the private object directory, drive links, and child map
are observable. It is **not behaviorally confirmed**. The original probe's
`CreateFileW` marker escaped to the real host temp directory. A strengthened
probe now pre-creates only the jailed marker and first calls `NtOpenFile` on the
counted native path `\??\C:\...`: on the tested host that direct native open
returns `STATUS_OBJECT_NAME_NOT_FOUND` (`0xc0000034`), leaves the jailed marker
unchanged, and creates no host marker. The same run reports that LUID device
maps are enabled. This rules out Win32 path conversion and Rust library caching
as the cause, but does not by itself prove which namespace-selection rule is
responsible. `chroot-win probe` keeps `devmap-apply` as a required failure.

### Intended mechanism and current gap

ntdll turns `C:\etc\hosts` into the NT path `\??\C:\etc\hosts`. `\??` is
resolved **per process**, in this order:

1. the process's **device map** directory, if one is set;
2. the logon session's `\Sessions\0\DosDevices\<LUID>`;
3. the global `\GLOBAL??`.

Inside those directories, `C:` is itself only a symbolic link to a volume
device. The design therefore creates a private object directory, fills it with
`A:`…`Z:` symlinks pointing at the jail's **device** path, and installs it as a
process's device map. The unresolved gap is why both native and Win32 file
lookup do not consume that observable map on the tested host. Do not build M1
launch plumbing on the assumption that it does.

### The algorithm

```
build(jail_dir, drives_to_keep):
  1. jail_dir must be drive-absolute; give it a trailing '\'
  2. QueryDosDeviceW("C:")  ->  \Device\HarddiskVolume3
     device_jail = that + jail_dir[2..]
     (The symlink target MUST be the device path. A DOS path would have to be
      resolved through the very device map being built.)
  3. NtCreateDirectoryObject("\BaseNamedObjects\ChrootDir<pid>",
                             DIRECTORY_ALL_ACCESS,
                             OBJ_CASE_INSENSITIVE | OBJ_INHERIT)
  4. for each present drive letter not in drives_to_keep:
         NtCreateSymbolicLinkObject("<L>:", RootDirectory = dir,
                                    OBJ_CASE_INSENSITIVE | OBJ_INHERIT,
                                    target = device_jail)
  5. harden the directory's DACL          <- NOT YET BUILT, see below
```

Then to launch: `CreateProcessW(CREATE_SUSPENDED, inherit_handles = TRUE)`, then
`NtSetInformationProcess(hProc, ProcessDeviceMap = 23, &hDir, sizeof(HANDLE))`,
then resume.

Two details that are easy to get wrong:

* The **set** form takes a bare `HANDLE`, not the full
  `PROCESS_DEVICEMAP_INFORMATION` union. Passing the union's size is rejected.
  This is why `types.rs` declares the set and query arms as separate structs.
* Handles are created **`OBJ_INHERIT`** so the child inherits them and the
  jail's lifetime follows the child. The CLI can then exit without tearing the
  jail down and without a babysitter thread.

**If setting the map fails, terminate the process.** Never resume a child that
was meant to be jailed and is not. `cw_exec::pe` must do this.

### Limits, stated plainly

* **Not a security boundary.** Object-manager entries can be added or
  overridden, never removed, so anything not shadowed still falls through to
  `\GLOBAL??`; and any process may install its own device map. Fine for a
  cooperative userland; not a sandbox.
* **KnownDLLs escape it.** `ntdll.dll`, `kernel32.dll` and friends are mapped
  from `\KnownDlls` by absolute path before redirection applies. You cannot
  stage a second Windows in the jail. (Irrelevant to the `elf` backend, whose
  guests load no Windows DLLs — a point in its favour.)
* **Not inherited.** A child reverts to the session default. A multi-process PE
  payload needs the propagator below.
* **Build 64-bit only.** A 32-bit process historically could not set the map on
  a 64-bit target; the reference tool works around it by re-launching a 64-bit
  helper (`HelperProcess/main.cpp::SetProcDeviceMap`, still present in the
  attachments). Building 64-bit only sidesteps the whole question.

### Propagating to descendants (`pe` only, M6)

The reference tool injects a DLL into each new process:
`VirtualAllocEx` + `WriteProcessMemory` of a position-independent stub, then
`NtQueueApcThread` (not `QueueUserAPC` — the real APC routine must not live in
kernel32, which may not be mapped yet) so the stub runs on resume and
`LdrLoadDll`s the helper. The helper hooks process creation, forces
`CREATE_SUSPENDED`, applies the map to the new child, re-injects itself, and
resumes.

The injector's mechanics are fully present in the attachments and are
trustworthy. The helper DLL's source was deliberately withheld by its author
(`ChrootHelp/WheresTheRest.txt`), so its hooking policy is reconstructed, not
copied.

**The `elf` backend needs none of this.** Guest processes there live inside our
own loader, so propagation is a property of our scheduler.

---

## 6. The `elf` backend — the real work

This is the goal and the bulk of the effort. Two fundamentally different
architectures are available, and picking deliberately matters more than any
other decision in the project.

### 6.1 Strategy A — direct execution

Guest code runs natively on the CPU; we intercept `syscall`.

You cannot let a `syscall` instruction execute: it traps to the NT kernel, which
reads the Linux syscall number in `rax` as an NT service number. Some Linux
numbers collide with real NT services, so this is not merely wrong, it is
actively dangerous. Interception options:

* **Rewrite the instruction.** Scan mapped executable pages for `0F 05` and
  replace it with **`0F 0B` (UD2)** — *exactly the same two bytes*, so no
  padding and no ambiguity — then service `EXCEPTION_ILLEGAL_INSTRUCTION` in a
  vectored exception handler, read the arguments from the `CONTEXT`, and advance
  `rip` by 2. Prefer UD2 over `int3`: `int3` is one byte, leaves a stale second
  byte, and collides with debuggers.
* **Rescan on every new executable mapping.** JITs and self-modifying code
  create syscall sites after the initial scan. Since we implement `mmap` and
  `mprotect`, every transition to `PROT_EXEC` is our code — rescan there.
* **Instrumentation callback as a safety net.**
  `NtSetInformationProcess(ProcessInstrumentationCallback = 40)` fires on every
  kernel-to-user transition with the original return address in `r10`, and needs
  no privilege for the current process. Use it *only* to detect a syscall site
  we failed to rewrite, and turn that into a loud diagnostic — never as the
  primary mechanism, because by the time it fires the NT syscall has already
  run.

**The `%fs` question.** Linux x86-64 puts thread-local storage at `%fs`;
Windows puts the TEB at `%gs`. That is a genuine stroke of luck: a guest setting
its FS base does not disturb the Windows runtime, so host and guest can share a
thread. To implement `arch_prctl(ARCH_SET_FS)` you need `wrfsbase`, gated on
`IsProcessorFeaturePresent(PF_RDWRFSGSBASE_AVAILABLE)` — which
`chroot-win probe` checks. **Unverified and important:** whether Windows
preserves a `wrfsbase`-written FS base across a context switch. Verify this on
a real machine before committing to Strategy A. If it does not hold, the FS base
must be emulated by rewriting `fs:`-prefixed accesses, which is a large job.

### 6.2 Strategy B — interpretation

Decode and execute guest instructions ourselves. Every syscall is trivially
caught because we never leave the interpreter; there is no `syscall`
interception problem, no self-modifying-code problem, and no FS-base problem
(segment bases are just fields in our CPU state). The cost is speed: roughly
10–100× slower than native without a JIT. `blink` (ISC) shows a small JIT
recovers most of that.

### 6.3 The recommendation

**Build the syscall and filesystem layers first, behind a `Cpu` trait. Start
with Strategy B for correctness, add Strategy A later for speed.**

This is not fence-sitting; it is the shortest path to a working POC:

* Strategy B has far fewer ways to fail silently, and the failures it does have
  are debuggable (you can single-step and print state).
* The syscall layer — which is the actual bulk of the work, and the part that
  makes this a chroot rather than an emulator — is identical either way.
* A `Cpu` trait means an interpreter can be developed and tested **on Linux
  CI**, where the whole guest-side behaviour can be compared against a real
  kernel.

### 6.4 Loading

1. **Parse and map.** `crates/cw-elf/src/elf.rs` is built and tested. Map
   `PT_LOAD` segments at `p_vaddr` (for `ET_EXEC`) or at a chosen base (for
   `ET_DYN`). Reserve the whole `image_span()` in one `VirtualAlloc` so relative
   addressing stays valid, then commit per segment with matching protections.
   Note Windows' 64 KiB allocation granularity against Linux's 4 KiB pages.
2. **Interpreter.** For a dynamic binary, load the `PT_INTERP` image
   (`/lib/ld-musl-x86_64.so.1`) too and jump to *its* entry. musl then links the
   program by making syscalls we service. Do **not** write a dynamic linker.
3. **Initial stack.** `crates/cw-elf/src/auxv.rs` is built and tested. musl
   reads `AT_PHDR`/`AT_PHNUM`/`AT_PHENT`/`AT_BASE` and dereferences `AT_RANDOM`
   before making a single syscall, so a wrong layout crashes with no
   diagnostics. Start with a **static** busybox, which needs no interpreter and
   exercises the fewest syscalls.

### 6.5 Syscalls

`crates/cw-elf/src/syscall.rs` holds the table, each entry tagged with the
milestone that must implement it. Number in `rax`; arguments in
`rdi, rsi, rdx, r10, r8, r9`; result in `rax`, with failures as a **negated
errno** (`-ENOENT` is `-2`). Never return a Win32 code —
`cw_core::Errno::from_win32` is the single conversion point.

Every path-taking syscall runs its argument through `Root::resolve` (§3) and
then hits the host with ordinary Win32 file I/O. The rootfs is plain files on
NTFS; **no ext4 driver is needed** (that was LinFS's rabbit hole).

An unimplemented syscall returns `ENOSYS` and logs its name. That is deliberate:
musl and busybox both probe for optional syscalls and fall back, so a clean
`ENOSYS` often keeps the guest running.

The genuinely hard ones, to schedule as explicit sub-projects rather than
hand-wave: `fork` (Windows has no equivalent — restrict to the
`vfork`+`execve` and `posix_spawn` shapes busybox actually uses), full
`clone`/threads, signals, `epoll`/`poll` fidelity, and termios for an
interactive shell.

---

## 7. Safety (goal 3)

`crates/cw-core/src/safety.rs`. Three layers, in order of how much they actually
protect:

1. **Path translation.** Under `elf`, every guest path goes through `Root`,
   which clamps `..` and re-resolves symlinks inside the jail. `rm -rf /`
   therefore walks the rootfs and stops. This is the real protection, and it is
   enforced by construction rather than by a blocklist. There is a test —
   `no_guest_path_escapes_the_rootfs` — that asserts it against a list of
   attacks.
2. **Refusing dangerous roots and binds.** A bind is a deliberate hole in layer
   1: `rm -rf /mnt/src` really does delete the host directory behind it, exactly
   as proot behaves. What the guard stops is rooting at, or binding, something
   catastrophic: a whole volume (`C:\`), a Windows system directory, a user
   profile root (`C:\Users`, `C:\Users\alice`), or a UNC share root. A project
   directory inside a profile is fine. `--allow-unsafe-paths` overrides.
3. **Read-only binds.** `BindPolicy::read_only` lets a host directory be shared
   without being writable. Additive; proot has no equivalent.

**What this does not stop, and must be documented in the README when it ships:**
the `pe` backend is not a sandbox (§5), and a writable bind is exactly as
dangerous as the host directory behind it. This is a seatbelt against
carelessness, not armour against malice.

---

## 8. The rootfs on NTFS

### Fetching

Resolve the current file from
`https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/latest-releases.yaml`
and read the `alpine-minirootfs` entry — filename plus sha256/sha512. **Verify
the hash.** Do not hardcode a version; it drifts.

As of 2026-08-31 the live values are:

```
file:   alpine-minirootfs-3.24.1-x86_64.tar.gz
size:   3698422
sha256: 41f73e3cf5fa919b8aa5ca6b30dc48f0da2720776d7423e2a7748211456fe081
```

Download with WinHTTP (`winhttp.dll`), which needs no crate and no bundled CA
store. `crates/cw-rootfs/src/inflate.rs` already implements gzip and DEFLATE,
including the CRC32 and length trailer check — a truncated download that still
inflates must not produce a silently incomplete rootfs.

### Extracting — where naive implementations break

Iterate tar entries yourself; do not shell out to `tar.exe`.

* **Symlinks.** The tarball is full of them. Store as
  `IO_REPARSE_TAG_LX_SYMLINK`, never follow them during extraction.
* **Hard links.** Later entries reference earlier ones; use `CreateHardLinkW`
  or copy.
* **Device nodes and FIFOs.** Cannot exist on NTFS. Either record them as an LX
  reparse point plus `$LXDEV`, or skip them and synthesize `/dev` at runtime
  (§3). Skipping is simpler and is what the POC should do.
* **Permissions and ownership.** Persist as `$LX*` EAs, below.
* **Illegal names.** Linux allows `: \ * ? " < > |`, control characters, and
  trailing dots and spaces. Open with the `\\?\` prefix to bypass Win32 name
  parsing, and encode illegal bytes with the Interix/Cygwin private-use-area
  scheme (byte `c` becomes `U+F000 + c`), which is what WSL's DrvFs uses so
  names round-trip through a WSL shell. Implemented in
  `cw_core::meta::{encode_name, decode_name}`. Note that *reserved* names
  (`CON`, `AUX`, `NUL`, `COM1`) need **no** encoding — they are only special to
  the Win32 parser, which `\\?\` bypasses.
* **Case collisions.** Two entries differing only in case need the parent
  directory marked case-sensitive **before** the second is created.

### Metadata — reuse WSL's encoding

Do not invent a scheme. WSL's is documented, and reusing it keeps the tree
inspectable and repairable from a real WSL distro.

* **Extended attributes**, each a little-endian `u32`: `$LXUID`, `$LXGID`,
  `$LXMOD` (full mode including type bits, e.g. `0o100755`), `$LXDEV` (two
  `u32`s, major and minor). Set via `NtSetEaFile`/`NtQueryEaFile`; the Win32 EA
  surface is too coarse. Source: Microsoft, "File Permissions for WSL".
* **Reparse tags** so a file's type is known from the directory entry without
  reading EAs. **Verified against `fs/smb/common/smbfsctl.h` in the Linux
  kernel, which implements the same interop contract:**

  | Tag | Value |
  |---|---|
  | `IO_REPARSE_TAG_LX_SYMLINK` | `0xA000001D` |
  | `IO_REPARSE_TAG_AF_UNIX` | `0x80000023` |
  | `IO_REPARSE_TAG_LX_FIFO` | `0x80000024` |
  | `IO_REPARSE_TAG_LX_CHR` | `0x80000025` |
  | `IO_REPARSE_TAG_LX_BLK` | `0x80000026` |

  The **LX symlink body is documented in `[MS-FSCC] 2.1.2.7`**: a little-endian
  `u32` version that must be **2**, then the target as **UTF-8 with no trailing
  NUL**. The FIFO/socket/device tags carry a **zero-length body** — the device
  numbers live in `$LXDEV`, and Linux's SMB client rejects a non-empty body.
  All of this is implemented and asserted in `cw_nt::reparse`.
* **Case sensitivity.** Set per directory as you `mkdir`, with
  `NtSetInformationFile(FileCaseSensitiveInformation,
  FILE_CS_FLAG_CASE_SENSITIVE_DIR)`. **Not inherited.** Requires the NTFS
  feature to be enabled on the machine; `chroot-win probe` checks it.

---

## 9. Alternatives considered and rejected

| Mechanism | What it gives | Why not |
|---|---|---|
| **Bind Link API** (`CreateBindLink`, Win11 ≥ 25314) | Mount-style redirection via `bindflt.sys` | **Requires administrator**, and links are **system-wide and persistent until reboot**. Violates goals 4 and 6. Optional enhancement at most; `probe` reports whether it exists. |
| **Server Silos** (`JobObjectCreateSilo`) | The real Windows container primitive | Largely undocumented, needs high privilege, brittle across builds. Violates goal 4. |
| **WinFSP / a filesystem driver** | A real mounted filesystem | Not on a stock CI runner. Violates goal 6. |
| **WSL bridge** | 100% real Linux, trivial to build | Violates goal 6. Removed from the design entirely. |
| **QEMU user-mode** | Foreign architectures | An external dependency; post-POC at best. |

---

## 10. Architecture as built

```
chroot-win/                       # cargo workspace, 0BSD, x86_64 Windows target
├── crates/
│   ├── cw-core/     portable   Error/Errno, Root translator, LX metadata, safety
│   ├── cw-nt/       mixed      NT/Win32 surface; buffer layouts are portable
│   ├── cw-rootfs/   mixed      fetch, SHA-256, gzip/DEFLATE, tar, NTFS extraction
│   ├── cw-elf/      portable   ELF64 parsing, initial stack, syscall table
│   └── cw-cli/                 the `chroot-win` binary
└── reference_attachments/       stripped prior art, read-only
```

**Dependency policy.** The tree builds with **zero third-party crates**. The NT
routines are not in any public header anyway; the Win32 subset used is small
enough that declaring it costs less than a dependency; gzip and tar are a few
hundred lines; argument parsing is a contract precise enough that a derive macro
would obscure it. This keeps the tree cleanly 0BSD and the build hermetic.
`crates.io` is reachable if a future need genuinely justifies it — but adding a
dependency needs an argument, not a shrug.

**Portable-first layout.** Buffer layouts, path translation, metadata encoding
and ELF parsing are compiled on every host and tested on Linux CI. Only the
calls that consume them are `#[cfg(windows)]`. This is deliberate: those are the
parts where correctness bugs live, and they should not need a Windows machine to
exercise. `cargo check --target x86_64-pc-windows-msvc` typechecks the Windows
code from Linux, including all the unsafe FFI, and is part of CI.

---

## 11. Milestones

| # | Milestone | Acceptance |
|---|---|---|
| **M0 (complete)** | `pull alpine` — fetch, verify sha256, extract with symlinks, perms, case | `chroot-win pull alpine` produces a tree whose `/bin/sh` is an LX symlink to `busybox` and whose `/etc/alpine-release` reads correctly |
| **M1** | `pe` backend: device-map chroot of one PE process | `chroot-win --backend=pe <rootfs> -- cmd.exe /c dir C:\` lists the rootfs, not the real `C:\`. `probe` passes `devmap-apply` |
| **M2** | `Root` + `--bind` + synthetic `/proc`,`/dev` wired into a backend | The escape tests in `root.rs` and `safety.rs` hold against a live filesystem, not just fakes |
| **M3 (complete)** | `Cpu` trait + interpreter skeleton; ELF image mapped and stack built | A static `hello` ELF reaches its entry point and its first `write` is observed |
| **M4** | Static musl busybox runs `cat /etc/alpine-release` | The M4 syscall set works end to end. **This is the Alpine showcase.** |
| **M5** | Interactive `/bin/sh` over ConPTY; dynamic musl via `PT_INTERP` | `chroot-win <rootfs>` gives a usable shell |
| **M6** | `pe` child propagation; name lookup for `--userspec`; DACL hardening | Multi-process PE payloads stay jailed |

M3 was inserted deliberately: it is the "does the loader work at all" step, and
splitting it out of M4 means the first ELF milestone is not also the first
syscall milestone.

**The POC bar is M4 running green on `windows-latest`.** The CI workflow at
`.github/workflows/ci.yml` already has the showcase job wired up and skipping
with a clear message; make it run.

---

## 12. Checkpoint — what exists today

**Built, tested, and green (313 tests passed on Windows; strict Clippy and the
Windows workspace build are clean):**

| Area | Where | State |
|---|---|---|
| Errors and Linux errno mapping | `cw-core/error.rs` | done |
| Path translator, binds, symlink resolution, `..` clamping | `cw-core/root.rs` | done and unit-tested |
| Safety guards, containment, read-only binds | `cw-core/safety.rs` | done and unit-tested |
| LX metadata: EAs, reparse tags, name encoding | `cw-core/meta.rs` | done and unit-tested |
| NT EAs, reparse points, and case sensitivity | `cw-nt/` | live Windows round-trips passed |
| NT device map | `cw-nt/devmap.rs`, `probe.rs` | construction is observable; behavioral redirection **fails** |
| Authenticated Alpine fetch and extraction | `cw-rootfs/`, `cw-cli/main.rs` | **M0 complete**; multipart APK inspection also tested |
| ELF64 parsing | `cw-elf/elf.rs` | done and unit-tested |
| Initial process stack and auxv | `cw-elf/auxv.rs` | done and unit-tested |
| Permission-checked guest memory | `cw-elf/memory.rs` | done for M3; sparse mappings, BSS, and R/W/X checks tested |
| CPU trait and interpreter skeleton | `cw-elf/cpu.rs` | **M3 complete**; bounded execution observes Linux syscalls |
| Static ELF loading | `cw-elf/loader.rs` | **M3 complete**; `ET_EXEC` and static PIE segments, BSS, stack, auxv, and entry state tested |
| Syscall table with milestone tags | `cw-elf/syscall.rs` | done; M4 dispatcher coverage is growing from real traces |
| Portable syscall runtime | `cw-elf/runtime.rs` | M4 handles checked `write`, exit, TLS setup, TID registration, root identity, `EFAULT`, `EBADF`, and `ENOSYS` |
| CLI parity with chroot + proot | `cw-cli/args.rs` | parser contract built and tested |

**Live M0 evidence (2026-09-01):** `pull alpine` authenticated the official
Alpine 3.24.1 x86_64 minirootfs (3,698,422 bytes, SHA-256
`41f73e3cf5fa919b8aa5ca6b30dc48f0da2720776d7423e2a7748211456fe081`)
and atomically published 84 regular files, 96 directories, and 335 LX
symlinks. `/etc/alpine-release` reads `3.24.1`; file and directory `$LX*` EAs
round-trip; the root is case-sensitive; and `/bin/sh` has reparse tag
`0xA000001D`, version 2, target `/bin/busybox`.

**Portable M3 evidence (2026-09-01):** a synthetic but structurally valid
static x86-64 `ET_EXEC` image is mapped at `0x400000`, starts at `0x401000`,
receives the ABI stack and auxv, and executes through the Strategy B
interpreter to an observed `write(1, 0x401018, 24)`. Reading those 24 bytes
through the permission-checked guest address space returns exactly
`hello from a mapped ELF\n`. The test also proves BSS zero-fill and rejects a
non-executable entry point, dynamic images, and truncated load segments.

**M4 progress (2026-09-01):** the portable runtime copies guest buffers through
`Memory`, dispatches `write`, resumes with the byte count in `rax`, and observes
`exit(7)`. The integration test captures exactly `hello end to end\n`; invalid
guest pointers return `-EFAULT` without reaching the host adapter, bad
descriptors return `-EBADF`, and unknown calls return `-ENOSYS`. The runtime
also handles `arch_prctl(ARCH_SET_FS)`, `set_tid_address`, and the root identity
queries reached by static musl.

The same session authenticated Alpine v3.24's x86_64
`busybox-static-1.37.0-r31.apk` (APK SHA-256
`b0d6cfc585d7fdd12df359cc5d38d5e45894e9e9e78c4059eb41577d022ec734`):
the control member's SHA-1 matches APKINDEX Q1, its RSA signature verifies with
Alpine key `6165ee59`, and the data member's SHA-256 matches `.PKGINFO`
`datahash`. The contained `bin/busybox.static` is a 1,038,696-byte static PIE
with SHA-256
`1690ed6db71fa35621537580135deb8de4f55f30a50d9d591050256e334cd8b9`.
The loader relocates its entry to `0x55555556bcb9` and `AT_PHDR` to
`0x555555550040`, maps an 8 MiB writable stack, and constructs the real argv for
`/bin/busybox cat /etc/alpine-release`. The bounded tracer reaches 17,467
instructions, including TLS and root-identity setup, then stops at syscall 2
with guest path `/etc/alpine-release` and `O_LARGEFILE | O_RDONLY`. Guest
stdout/stderr writes and open paths are copied through checked memory. The
runtime now dispatches that call into a persistent read-only descriptor table;
every host path is resolved through `cw_core::Root`, and Windows link discovery
accepts LX symlinks while rejecting other reparse types. The tracer is not yet
connected to this adapter, so no later BusyBox behavior is claimed.

**Not built:** tracer integration for the rooted file adapter, the remaining M4
syscall handlers and real static-musl instruction coverage, the PE execution
backend, `/proc` and `/dev`, ConPTY, the `-R`/`-S` bind sets, DACL hardening, and
`--userspec` name lookup.

---

## 13. Next session — start here

In order:

1. **Keep M0 green.** Any extractor change must preserve authenticated size and
   SHA-256 checks, fresh-target publication, path containment, the live counts,
   LX EAs, case sensitivity, and the `/bin/sh` reparse target above.
2. **Treat M1 as behaviorally blocked on the tested host.** The raw NT and
   Win32 paths have both been tested; keep `devmap-apply` failing until a child
   actually opens the jailed path. An observable map is not acceptance.
3. **Implement M1 only after that prerequisite passes.** Use suspended process
   creation and retain the terminate-on-failure rule; never resume an unjailed
   child.
4. **Keep M3 green and proceed to M4 from evidence.** Connect `trace-elf` to the
   persistent `RootFileSystem` rooted at the extracted evidence tree, route the
   observed syscall 2 through the normal runtime dispatcher, and run exactly one
   BusyBox trace. Record its next blocker before implementing anything else.
5. **Keep every filesystem syscall behind `Root`.** Add the next observed
   `read`/`fstat`/`close` operation through the same adapter. Validate guest
   output memory before a host read advances descriptor state. The M4 acceptance
   remains `cat /etc/alpine-release`.

**Invariants to keep.**

* Every guest path goes through `Root::resolve`. No exceptions, no shortcuts.
* Guest-facing errors are Linux errnos, never Win32 codes.
* Anything unimplemented returns a `NotImplemented` naming its milestone, or
  `ENOSYS`. Never a silent wrong answer.
* Buffer layouts and pure logic stay in portable modules, so they stay tested on
  Linux CI.
* No third-party crates without an argument in this document.
* No WSL, WinFSP, Podman, MSYS2, or QEMU — the POC runs on a bare CI runner.

**Commands.**

```
cargo test --workspace --all-targets              # 334 tests on Windows at this checkpoint
cargo check --target x86_64-pc-windows-msvc       # typecheck the Windows code
cargo run -q -p cw-elf --example trace-elf -- target\m4-evidence\root\bin\busybox.static 250000 --argv0 /bin/busybox cat /etc/alpine-release
cargo run -p cw-cli -- probe                      # verify this document's claims
cargo run -p cw-cli -- pull alpine --dir ROOT     # reproduce the M0 evidence
cargo run -p cw-cli -- --help
```

---

## 14. Accuracy record

Everything below was checked while writing this document. Claims are marked with
what backs them.

**Verified against the reference source** (`reference_attachments/`): the device
map algorithm, the object-directory and symlink construction, the DOS-to-device
path translation, `ProcessDeviceMap == 23`, the `OBJ_INHERIT` handle-lifetime
trick, the set form taking a bare `HANDLE`, the injector's use of
`NtQueueApcThread`, and the WoW64 32→64 restriction (evidenced by
`HelperProcess/main.cpp::SetProcDeviceMap`, which exists precisely to work
around it).

**Verified against primary external sources:**

| Claim | Source | Result |
|---|---|---|
| Alpine 3.24.1 minirootfs, sha256 `41f73e3c…` | live `latest-releases.yaml` | confirmed |
| LX reparse tag values | Linux `fs/smb/common/smbfsctl.h` | confirmed exactly |
| LX symlink body: version 2, UTF-8, no NUL | `[MS-FSCC] 2.1.2.7`, via Linux's `reparse.c` | **confirmed — this was previously believed undocumented** |
| Device-node reparse bodies are zero-length | Linux `reparse.c` rejects non-zero | confirmed |
| `$LXUID`/`$LXGID`/`$LXMOD`/`$LXDEV` | Microsoft, "File Permissions for WSL" | confirmed |
| Bind Link: admin-only, system-wide, until reboot, Win11 25314 | Microsoft Learn | confirmed — hence rejected in §9 |
| `ProcessInstrumentationCallback` = 40, no privilege needed | multiple independent write-ups | confirmed |
| `PF_RDWRFSGSBASE_AVAILABLE`; Win8.1+ enables the instructions | Microsoft Learn | confirmed |
| `blink` is ISC | its LICENSE | confirmed |
| HelloElf has no license | no LICENSE file in the repository | confirmed — **study only** |

**Known gaps and unverified claims:**

1. The current behavioral device-map probe fails: the child observes the map,
   but raw `CreateFileW` still reaches the host. The PE backend is blocked until
   that result is explained and reversed by evidence.
2. Whether Windows preserves a `wrfsbase`-written FS base across a context
   switch. This decides whether Strategy A (§6.1) is viable. **Verify before
   committing to it.**
3. The M4 syscall set is an estimate from typical busybox behaviour. Instrument
   a real run and correct it from evidence.
4. The `-R`/`-S` bind sets need adapting to Windows and are not yet designed
   (§4).
5. The dependency-free inflater validates structure, CRC32, and ISIZE but does
   not yet expose a decompressed-output limit. The authenticated rootfs path is
   bounded on compressed input; add a pervasive output budget before treating
   `inflate`/`gunzip` as a hostile-input general-purpose API.

---

*The stripped prior art this document relies on is in
[`./reference_attachments/`](./reference_attachments/README.md). An implementing
agent should not need the original archives.*
