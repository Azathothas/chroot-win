# PROTOTYPE — A true `chroot`/`proot` for Windows, in Rust

> **Status:** research / design document. Standalone — an implementing agent needs
> no prior conversation. Self-contained enough to build from, but **treat every
> concrete API detail as "verify before shipping"** — flagged inline with ⚠. The
> stripped prior-art it draws on lives in [`./reference_attachments/`](./reference_attachments/README.md).
>
> **Goal (the POC bar):** download Alpine's `x86_64` mini-rootfs, extract it on
> Windows, and use *our own tool* — no WSL required for the core path, no third-party
> chroot binary — to do what Linux `chroot(8)` and `proot(1)` do: run a program with
> the rootfs as its `/`, with bind mounts, a synthetic `/proc` & `/dev`, and an
> interactive shell.
>
> **License target:** `0BSD` (public-domain-equivalent), so the result benefits the
> whole community with zero strings.

---

## 0. TL;DR for the implementer

There are **two independent problems** hiding inside "chroot for Windows". Conflating
them is the mistake that sinks most attempts. Keep them separate:

1. **Filesystem rooting** — make a process treat directory `X` as `/`. On Windows
   this is genuinely solvable with **zero drivers** using the NT object manager's
   *per-process device map* (`NtSetInformationProcess(ProcessDeviceMap)`). This is
   exactly what the airesoft "Chroot for Windows" tool does, and it still works on
   Windows 10/11. **This part is real, small, and achievable.**

2. **Executing the guest's binaries.** Alpine's rootfs contains **Linux ELF**
   executables (`/bin/busybox` is ELF, linked against musl). Windows cannot run ELF.
   `chroot`/`proot` on Linux never had this problem because the host *is* Linux. On
   Windows, "run the Alpine userland" means one of: (a) a **usermode Linux-syscall
   emulator + ELF loader** (this is essentially a tiny WSL1 — large but the only
   truly self-contained answer); (b) **shell out to WSL**; (c) run **Windows PE**
   programs in the jail instead (true chroot, but not the Alpine userland).

The honest consequence: a **0-dependency tool that runs the Alpine userland is a
multi-quarter effort** (you are re-implementing a Linux personality). But you can
ship *useful, real* milestones long before that, and the device-map primitive gives
you a genuine "true chroot" on day one. This document lays out the layered plan so
the agent builds the achievable core first and treats the ELF personality as an
explicit, staged subsystem — not an afterthought.

The recommended shape:

```
chroot-win (Rust, 0BSD)
├── core rooting primitive:  NT per-process device map  (no driver, no admin)   ← Tier 0, ship first
├── rootfs manager:          download + extract Alpine, handle symlinks/perms/case ← Tier 0
├── proot-style translator:  logical path rewriting + binds + synthetic /proc,/dev ← Tier 1
├── exec backend (pluggable):
│     ├─ pe:   run Windows PE programs in the jail (device-map chroot)            ← Tier 1, honest "chroot"
│     ├─ wsl:  hand ELF execution to an existing WSL distro/kernel                ← Tier 2, full compat, optional dep
│     └─ elf:  usermode ELF loader + Linux syscall shim  (the real "proot")       ← Tier 3, the hard core
└── terminal:               ConPTY front-end for interactive shells
```

---

## 1. What the two references actually are

### 1.1 airesoft "Chroot for Windows" v2.0 (C++) — `reference_attachments/airesoft-chroot/`

A ~250 KB native tool (XP … Windows 10) that runs a process with a chosen directory
as its filesystem root, **without any kernel driver and without admin rights**. It is
the proof that "true chroot" is possible on stock Windows. Mechanism (verified from
its source; see §3):

- Create a private **object-manager directory** `\BaseNamedObjects\ChrootDir<pid>`.
- For every drive letter you are *not* keeping, create an object-manager **symbolic
  link** (`A:`, `B:`, …) inside that directory pointing at the **device path** of the
  jail directory.
- Launch the target `CREATE_SUSPENDED`, then call
  `NtSetInformationProcess(hProc, ProcessDeviceMap, &hDir, …)` to install that
  directory as the process's **device map**. Now every `C:\…` the child resolves goes
  through *our* symlinks → into the jail. Resume the thread.
- A helper DLL (`ChrootHelp.dll`, source deliberately withheld by the original
  author — see `ChrootHelp/WheresTheRest.txt`) is injected to **propagate** the jail
  to grandchildren (children do **not** inherit the device map automatically) and,
  optionally, redirect the registry.

What it is **not**: it runs **Windows** programs in the jail. It does not and cannot
run Linux ELF. Its own readme lists the ceilings: KnownDLLs bypass the jail, you can't
build "a second Windows" in the jail, registry can't be trapped before a certain
startup point.

### 1.2 LinFS (Rust, abandoned) — `reference_attachments/linfs/`

A previous agent's far larger "mount ext4/xfs/btrfs/f2fs on Windows + chroot + Linux
terminal" toolkit. Most of it (FS drivers, WinFSP mount, egui/axum GUI, installer) is
**out of scope** and was stripped. Three things are worth keeping:

- `linfs-chroot/src/root.rs` — a clean, tested **proot-style logical path
  translator**: normalises paths, clamps `..` at `/` (no escape), resolves bind
  mounts by longest-prefix. This is the model for Tier 1. Copy the *algorithm*.
- `linfs-terminal/src/{pty.rs,wsl.rs,busybox.rs}` — process/stdio plumbing, the
  WSL-bridge idea, and a one-line stub admitting the embedded-busybox+ELF-loader tier
  was never built.
- `linfs-core/src/{fs.rs,block.rs,error.rs}` — tidy trait shapes to reuse.

⚠ LinFS's README/architecture describe an *aspirational* system; large parts
(ELF loader, real WinFSP, most FS write paths) are stubs. Read its docs as intent,
not as shipped behaviour.

---

## 2. Background: `chroot`, `proot`, and what "equivalent" means on Windows

- **`chroot(2)`/`chroot(8)` (Linux):** a privileged syscall that changes the calling
  process's root directory. Cheap because the kernel already resolves every path
  against a per-process root. Windows has no single "root directory" concept — paths
  are rooted at **volume devices** reached through the **DOS device namespace**
  (`C:` → `\Device\HarddiskVolumeN`). So the Windows analogue of "change the root" is
  "change what the drive letters point at, per process" — precisely the device map.

- **`proot(1)` (Linux, unprivileged):** uses `ptrace` to intercept every syscall of
  the tracee and **rewrite path arguments** so the guest rootfs looks like `/`, plus
  bind mounts and (via QEMU user) foreign-arch execution — all in userspace, no root.
  The Windows analogue of proot's *path rewriting* is either (a) the device map
  (kernel does the rewrite for us, for PE processes) or (b) a syscall shim in our own
  ELF loader that runs each guest path through a `Root::resolve` translator before
  touching the host FS.

**Definition we adopt for "true chroot/proot on Windows":** a process (and its
descendants) for which every filesystem lookup is confined to, and rooted at, an
extracted Linux rootfs directory, with bind mounts and synthetic `/proc`,`/dev`,
started from an unprivileged CLI — matching the *observable behaviour* of
`chroot`/`proot`, using the closest-fitting native Windows mechanism per execution
backend.

---

## 3. The core rooting primitive — NT per-process device map (Tier 0)

This is the single most important technique in this document. It is how you get a
genuine, driver-free, admin-free chroot on Windows. Re-derived from
`airesoft-chroot/src/{main.cpp,directory.cpp,undeclared.h}`.

### 3.1 Why it works — the Windows path-resolution chain

A Win32 path like `C:\etc\hosts` is resolved by ntdll to the NT path
`\??\C:\etc\hosts`. `\??` is the **per-process DOS device directory**. The kernel
resolves `\??` in this order (per Project Zero's write-up of the object manager):

1. the process's **device map** directory, if one is set (our `ChrootDir<pid>`);
2. the per-logon-session directory `\Sessions\0\DosDevices\<LUID>`;
3. the global `\GLOBAL??`.

Inside those directories, `C:` is *itself* just a symbolic link to
`\Device\HarddiskVolume3` (or wherever). **If we put our own `C:` symlink in the
process's device map, pointing at the jail's device path, then every absolute path the
process opens is transparently redirected into the jail** — with no hooks, no driver,
no code in the child. The kernel does the work.

Caveats baked into the mechanism (⚠ all confirmed by the airesoft readme + PZ):

- You can only **override or add** device entries, never *remove* them — the fallback
  to `\GLOBAL??` means a name you don't override is still reachable. So a jailed
  process can still reach devices you didn't shadow (this is why airesoft shadows
  *all* non-kept drive letters).
- **KnownDLLs escape the jail.** `ntdll.dll`, `kernel32.dll`, etc. are mapped from the
  `\KnownDlls` section object by absolute path *before* your redirection matters, so
  core Windows DLLs always load from the real `System32`. You cannot build "a second
  Windows" in the jail. (Irrelevant for running *Linux* payloads via the ELF backend,
  which don't load Windows DLLs — a point in favour of Tier 3.)
- **Children do not inherit the device map.** Each new process reverts to the session
  default. Propagation requires re-applying the map to every child (§3.4).
- ⚠ **WoW64 quirk:** historically a 32-bit process could not set the device map on a
  64-bit process. Build the tool **64-bit only** and you sidestep it. Verify on your
  target Windows build.
- The device map governs the **DOS device namespace only** — it is a *filesystem*
  root, not a security boundary. Any process with enough rights can set its own device
  map; a hostile jailed *native* process is not truly contained (see §11). For our
  POC — running a cooperative Linux userland — this is fine; for a security sandbox it
  is not sufficient on its own.

### 3.2 The NT calls and structs you need

From `undeclared.h` (copy these declarations; they are not in the public SDK headers):

```c
// ntdll exports, resolved via GetProcAddress(GetModuleHandle("ntdll.dll"), …)
NtCreateDirectoryObject(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
NtCreateSymbolicLinkObject(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PUNICODE_STRING target);
NtSetInformationProcess(HANDLE, PROCESSINFOCLASS, PVOID, ULONG);
RtlDetermineDosPathNameType_U(PCWSTR);          // classify a path
RtlSetLastWin32ErrorAndNtStatusFromNtStatus(NTSTATUS);

#define ProcessDeviceMap  23   // PROCESSINFOCLASS value

// For NtSetInformationProcess(ProcessDeviceMap): the "set" form takes a bare
// HANDLE to the directory object (airesoft passes &hDir, sizeof(hDir)).
typedef struct _PROCESS_DEVICEMAP_INFORMATION {
    union {
        struct { HANDLE DirectoryHandle; } Set;
        struct { ULONG DriveMap; UCHAR DriveType[32]; } Query;
    };
} PROCESS_DEVICEMAP_INFORMATION;

// OBJ_INHERIT 0x02, OBJ_CASE_INSENSITIVE 0x40, DIRECTORY_ALL_ACCESS etc.
```

In Rust, get these via the `windows`/`ntapi` crates or `GetProcAddress` + a `type`
alias. ⚠ `ntapi` crate exposes `NtSetInformationProcess`, `ProcessDeviceMap`,
`OBJECT_ATTRIBUTES`, `NtCreateDirectoryObject`, `NtCreateSymbolicLinkObject`,
`UNICODE_STRING` — prefer it over hand-rolling FFI, but confirm the `ProcessDeviceMap`
set-path signature (some wrappers only model the query union).

### 3.3 The algorithm (from `directory.cpp::CreateObjectDirectory` + `main.cpp::RunCommand`)

```
build_jail_device_map(jail_dir, drives_to_keep) -> HANDLE hDir:
  1. jail_dir = GetFullPathName(ExpandEnvironmentStrings(jail_dir)); ensure trailing '\'
  2. Translate jail_dir from DOS to DEVICE path:
        drive = jail_dir[0..2]              // e.g. "C:"
        QueryDosDevice(drive, buf)          // -> "\Device\HarddiskVolume3"
        device_jail = buf + jail_dir[2..]   // "\Device\HarddiskVolume3\alpine\rootfs\"
     (You MUST use the device path, not "C:\...", as the symlink target — a DOS path
      re-enters the device map and cannot be resolved during that lookup.)
  3. name = "\BaseNamedObjects\ChrootDir<currentPID>"
     NtCreateDirectoryObject(&hDir, DIRECTORY_ALL_ACCESS,
                             OBJECT_ATTRIBUTES{name, OBJ_CASE_INSENSITIVE|OBJ_INHERIT})
  4. for each drive index 0..26 present in GetLogicalDrives() and NOT in drives_to_keep:
        oa = OBJECT_ATTRIBUTES{ "<Letter>:", OBJ_CASE_INSENSITIVE|OBJ_INHERIT,
                                RootDirectory = hDir }
        NtCreateSymbolicLinkObject(&hLink, 0, &oa, UNICODE_STRING(device_jail))
        keep hLink open (its OBJ_INHERIT handle will be inherited by the child)
  5. Harden the directory DACL so only Admins/SYSTEM can add objects, Everyone read
     (directory.cpp::SetEveryoneReadSD) — stops other users tampering with the jail.
  6. return hDir
```

Then to launch (RunCommand):

```
run_in_jail(hDir, cmdline):
  si = STARTUPINFO; pi = PROCESS_INFORMATION
  CreateProcess(cmdline, CREATE_SUSPENDED | CREATE_NEW_CONSOLE | CREATE_DEFAULT_ERROR_MODE,
                inherit_handles = TRUE, cwd = "<KeptDrive>:\\" or NULL, &si, &pi)
  NtSetInformationProcess(pi.hProcess, ProcessDeviceMap, &hDir, sizeof(hDir))
     // FAIL -> TerminateProcess (do not let an un-jailed process run)
  inject_propagator(pi.hProcess, pi.hThread)   // §3.4 (needed for grandchildren)
  ResumeThread(pi.hThread)
```

The **OBJ_INHERIT handle-lifetime trick** (directory.cpp comments): the symlink and
directory handles are created inheritable and duplicated into the child, so the jail's
object lifetime is tied to the child process — the parent can exit without tearing
down the jail, and no `WaitForSingleObject` babysitter thread is needed.

### 3.4 Propagating the jail to descendants

Because the device map is not inherited, airesoft injects a helper DLL into each new
process. The **injector** (`HelperProcess/main.cpp` + `loadcodex86.asm`/`loadcodex64.asm`)
is fully present and is the pattern to reuse:

1. `VirtualAllocEx(child, …, PAGE_EXECUTE_READWRITE)`.
2. `WriteProcessMemory` a small position-independent **asm stub** + a `LoaderParams`
   struct (pointer to `LdrLoadDll`, the DLL path as a `UNICODE_STRING`, and the offset
   of the DLL's `InitializeProcess` export).
3. `NtQueueApcThread(child_thread, stub, &params, …)` — when the suspended child
   resumes, the APC runs the stub, which calls `LdrLoadDll` to load our helper DLL and
   jumps to `InitializeProcess`. (They use `NtQueueApcThread`, not `QueueUserAPC`,
   because the real APC routine must not live in kernel32, which may not be present at
   that point.)
4. The child reaches the helper via a `\??\Chroot:` object symlink pointing at our
   exe's *device* folder, so it can find the DLL from inside the jail without opening a
   hole (directory.cpp::CreateChrootSymlink).

The helper DLL's job (`ChrootHelp/WheresTheRest.txt` — the original DLL source is
withheld, this is its spec, which you re-implement):

- Hook process creation (`CreateProcess*`/`NtCreateUserProcess`) → force
  `CREATE_SUSPENDED` → after creation, `NtSetInformationProcess(ProcessDeviceMap)` on
  the new child with the inherited directory handle → re-inject itself → resume. This
  keeps the *entire process tree* jailed.
- (Optional) trap registry opens/creates and redirect (out of scope for Alpine).

⚠ **For the ELF backend (Tier 3) you do not need this DLL at all.** Guest "processes"
there are threads/tasks *inside your loader*, so propagation is a property of your own
scheduler, not of Windows process creation. The injector matters only for the **PE
backend** (Tier 1) where you jail real Windows child processes. Implement the PE
propagator only if/when you support multi-process PE payloads; a single jailed PE
process needs just §3.3.

### 3.5 What Tier 0 delivers on its own

`chroot-win run --backend pe <rootfs> -- C:\Windows\System32\cmd.exe` gives a real cmd
whose `C:\` is the rootfs. Useful for testing the rooting primitive and for Windows
payloads, and it is a legitimate "chroot for Windows." It will **not** run
`/bin/busybox` (ELF). That is Tier 3's job.

---

## 4. The execution problem, honestly — running the Alpine userland

This is the crux and the place to set expectations. Alpine `x86_64` binaries are ELF64
linked against **musl libc** (`/lib/ld-musl-x86_64.so.1`). To run them on Windows you
need something that (a) loads ELF into memory and (b) services Linux `syscall`
instructions. Options, cheapest-to-build first:

### 4.1 Backend `wsl` (Tier 2) — full compatibility, optional dependency

If a WSL2 kernel is present, hand execution to it: mount/copy the rootfs where WSL can
see it and run `wsl.exe --exec chroot <rootfs> /bin/sh` (or `--import` the tarball as a
throwaway distro). This is the LinFS `wsl.rs` idea. **Pros:** 100% real Linux, trivial
to build. **Cons:** depends on WSL (a heavy dependency the user explicitly wants to
avoid), requires the Windows optional component + virtualization. Ship it as an
*optional* backend and a compatibility yardstick ("does our own backend match WSL's
output?"), never as the core.

### 4.2 Backend `elf` (Tier 3) — the real, self-contained "proot for Windows"

A usermode **ELF loader + Linux `x86_64` syscall emulator**, entirely in our process,
no driver, no WSL. This is what makes the tool actually independent. It is effectively
a minimal **WSL1-style personality** or a Windows-native **proot**. Prior art proving
it is feasible in userland: `trungnt2910/HelloElf` (ELF loader + syscall handler +
Zydis-based translation, all usermode); the historical "Emulate Linux system calls on
Windows" work; WSL1 itself. Scope, in build order:

1. **ELF64 loader.** Parse `Elf64_Ehdr`/`Phdr`; `VirtualAlloc` and map `PT_LOAD`
   segments at (or near) `p_vaddr` with correct page protections; set up the stack with
   `argv`, `envp`, and the **auxv** (`AT_PHDR`, `AT_PHENT`, `AT_PHNUM`, `AT_ENTRY`,
   `AT_RANDOM`, `AT_PAGESZ`, `AT_BASE`…). For dynamic binaries, also load the musl
   interpreter named by `PT_INTERP` and jump to *its* entry; musl then does the rest of
   dynamic linking by making syscalls you service. (Loading the static-PIE `ld-musl`
   and letting it link the program is far less work than writing your own dynamic
   linker.) Alpine's `busybox` can also be the **static** musl build — start there:
   a static busybox needs no interpreter and exercises the fewest syscalls.
2. **Syscall dispatch.** Linux `x86_64` uses the `syscall` instruction (number in
   `rax`, args in `rdi,rsi,rdx,r10,r8,r9`). You cannot take `syscall` directly (it
   traps to the NT kernel). Two ways to intercept:
   - **Instruction rewriting / binary translation** (HelloElf's approach, via a
     disassembler like `iced-x86` in Rust): scan mapped code, replace `syscall` (0F 05)
     with a call/int into your dispatcher. Robust but complex (self-modifying code,
     JITted code, alignment).
   - **Veh/int3 trap:** patch each `syscall` site to `int3` and catch via a vectored
     exception handler that reads `rax`/args, services it, advances `rip`. Simpler to
     start; watch performance and code you can't pre-scan.
   ⚠ Both are non-trivial; prototype with a handful of syscalls and static busybox.
3. **Syscall implementations — the long tail.** Each file syscall runs its path through
   the **Tier 1 translator** (§5) and then hits the host. Minimum set for a static
   busybox `sh` + coreutils session (≈40 calls): `read write open/openat close
   lseek stat/fstat/newfstatat readlink/readlinkat getdents64 brk mmap/munmap mprotect
   arch_prctl set_tid_address set_robust_list rt_sigaction rt_sigprocmask ioctl(TCGETS
   for isatty) getpid getuid/geteuid/getgid/getegid uname fcntl dup/dup2 pipe2 clone/fork
   execve wait4 exit/exit_group nanosleep clock_gettime getcwd chdir access/faccessat
   fchmodat utimensat`. Map to Win32: file ops → `CreateFileW`/`ReadFile` on translated
   paths; `mmap(MAP_ANON)` → `VirtualAlloc`, file mmap → `CreateFileMapping`/`MapViewOfFile`;
   `brk` → a reserved arena; `clone`/`fork` → the hard ones (see below). Return Linux
   errnos, not Win32 errors.
4. **The genuinely hard parts** (schedule as explicit sub-projects, don't hand-wave):
   `fork` (Windows has no fork — emulate with a fresh loader process + state copy, or
   restrict to `posix_spawn`/`vfork+execve` patterns busybox actually uses), full
   `clone`/threads, signals, `/proc` and `/dev` (synthesize — §5.3), `epoll`/`poll`
   fidelity, TTY/termios semantics for an interactive shell (bridge to ConPTY),
   pathname **case sensitivity** (§8) and metadata (§8).
5. **Filesystem backing.** In Tier 3 the "rootfs" is just an **extracted directory
   tree on NTFS** (§7). Syscalls translate guest paths → host NTFS paths under the
   rootfs and use ordinary Win32 file I/O. You do **not** need an ext4 driver (that was
   LinFS's rabbit hole). Keep the rootfs as plain files.

**Reality check to put in front of the user:** Tier 3 is the bulk of the work and is
where "as little dependency as possible" collides with "run a foreign OS's binaries."
It is buildable (WSL1, proot, HelloElf all prove it) but it is a *personality layer*,
not a weekend project. Deliver Tiers 0–2 first; grow Tier 3's syscall coverage against
the Alpine POC as the concrete test.

### 4.3 Backend `pe` (Tier 1) — real chroot for *Windows* programs

Already covered in §3. Not a path to the Alpine userland, but it is "true chroot" and
validates the rooting core. Keep it.

---

## 5. The proot-style path translator (Tier 1) — from `linfs-chroot/src/root.rs`

Whether syscalls come from the `elf` backend or you build a lighter "path-faking"
layer, you need a translator that turns a guest path into a real host location, with
bind mounts and no escapes. LinFS's `Root` is the tested model. Reuse its algorithm:

```rust
enum Resolved { Guest(String), Host(PathBuf) }   // Guest = under rootfs; Host = a bind target

struct Root { rootfs: PathBuf, binds: RwLock<BTreeMap<String, PathBuf>> }

impl Root {
    // guest must be absolute; store normalized
    fn bind(&self, host: &Path, guest: &str) -> Result<()>;

    // Resolve `path` (absolute, or relative to `cwd`) inside the chroot.
    fn resolve(&self, cwd: &str, path: &str) -> Result<Resolved> {
        let combined = join(cwd, path);
        let norm = normalize_guest(&combined);   // splits on '/', drops "" and ".",
                                                  // pops on "..", CLAMPS at "/" (no escape)
        // longest-prefix bind match -> Host(host_base.join(suffix)); else Guest(norm)
    }
}
```

Key properties to preserve (they are what make it a correct chroot):

- `resolve("/", "../../etc")` → `/etc` — `..` can never escape the root (see the
  `chroot_clamps_dotdot` test in `root.rs`).
- Longest-prefix bind wins (`chroot_bind_prefix_longest` test): `/mnt` and `/mnt/host`
  can both be binds; the deeper one takes the subtree.
- For the `Guest` case, the real host path is `rootfs.join(norm.trim_start_matches('/'))`.

### 5.1 `--bind` (proot's `-b host:guest`)

`bind.rs` is a stub in LinFS. Implement: parse `host:guest` (or `-b /host:/guest`),
call `Root::bind`. When `resolve` returns `Host(p)`, the backend operates directly on
the Windows path `p` (subject to case/metadata rules). This is how `/mnt/c` →
`C:\Users\…` style sharing works, exactly like proot.

### 5.2 Symlink resolution inside the guest

⚠ A correct chroot must resolve guest **symlinks against the guest root**, not the
host. When a translated host path is a Linux symlink (stored as a WSL-style reparse
point or a plain text target — §7/§8), read its target and re-resolve it through
`Root` (bounded loop count to stop cycles). Do **not** let Win32 follow it natively, or
an absolute guest symlink like `/lib → /usr/lib` will escape to `C:\lib`. This is the
single most common chroot-correctness bug — test it explicitly.

### 5.3 Synthetic `/proc` and `/dev` (`proc.rs` stub)

proot/chroot users expect these. Synthesize in the translator/backend, backed by
memory, not files:

- `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random`, `/dev/urandom`, `/dev/tty`,
  `/dev/console`, `/dev/stdin|stdout|stderr` — special-case in `open`/`read`/`write`.
- `/proc/self`, `/proc/<pid>`, `/proc/mounts`, `/proc/cpuinfo`, `/proc/meminfo`,
  `/proc/self/exe`, `/proc/self/fd/*`, `/proc/self/maps` — generate on read. busybox and
  apk poke at several of these; add them as the POC demands.

---

## 6. Modern Windows primitives worth knowing (options, not requirements)

The device map (§3) is the recommended core. But an implementing agent should know the
alternatives so it picks deliberately:

| Mechanism | What it gives | Cost / caveats | Verdict for this project |
|---|---|---|---|
| **Per-process device map** (`NtSetInformationProcess(ProcessDeviceMap)`) | True per-process `/`-swap for PE processes, no driver, no admin | Not inherited (needs injector); KnownDLLs escape; not a security boundary | **Primary rooting primitive (Tier 0/1).** |
| **Bind Link API** (`CreateBindLink`/`RemoveBindLink`, `bindlink.dll`, Win11 ≥ build 25314) | Mount-style redirection of a virtual path to a backing path via `bindflt.sys` (shadow / anchorless / `…_MERGED` / `…_READ_ONLY`, with exceptions) | **Admin required**; **system-wide & persistent until reboot/removal** (not per-process); Win11-only | Handy for **bind mounts** on modern Win11 and for presenting the rootfs at a fixed path, but its system-wide + admin nature makes it wrong for lightweight per-invocation chroot. Optional enhancement, not the core. ⚠ |
| **Server Silos** (`NtSetInformationJobObject(JobObjectCreateSilo)` → `PspConvertSiloToServerSilo`) | The real Windows-container primitive: redirects object manager, registry, and more per-silo | Largely **undocumented**, needs high privilege, complex, brittle across builds | Overkill and fragile; **do not** base the tool on it. Note it exists. |
| **WSL DrvFs metadata** (`$LXUID`,`$LXGID`,`$LXMOD`,`$LXDEV` EAs + LX reparse tags) | A ready-made, interop-friendly on-disk encoding of Linux uid/gid/mode/special-files on NTFS | It's a convention, not an API | **Adopt this encoding** for the extracted rootfs (§8) so the tree is also WSL-inspectable. Strongly recommended. |
| **Per-directory case sensitivity** (`fsutil file setCaseSensitiveInfo <dir> enable` / `FILE_FLAG_POSIX_SEMANTICS`) | Lets an NTFS directory hold `Makefile` and `makefile` | **Not inherited** — must set per directory as you extract; needs the NTFS feature enabled | **Use during extraction** (§8). Essential for a faithful rootfs. |

Bind-link exact API (⚠ verify against `bindlink.h`):

```c
HRESULT CreateBindLink(PCWSTR virtualPath, PCWSTR backingPath,
                       CREATE_BIND_LINK_FLAGS flags,       // MERGED, READ_ONLY, …
                       UINT32 exceptionCount, PCWSTR* const exceptionPaths);
HRESULT RemoveBindLink(PCWSTR virtualPath);
// header bindlink.h, lib bindlink.lib, dll bindlink.dll; Administrator only.
```

---

## 7. Getting & extracting the Alpine rootfs (Tier 0 plumbing)

The POC's first user-visible command. Steps and the Windows-specific traps:

1. **Download.** Alpine publishes a *mini rootfs* tarball. Resolve the current file from
   `https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/latest-releases.yaml`
   (find the `alpine-minirootfs` entry — filename + sha256/sha512). As of this writing
   the latest is `alpine-minirootfs-3.24.1-x86_64.tar.gz` (~3.7 MB; sha256 in the yaml).
   ⚠ Version drifts — read the yaml, don't hardcode. **Verify the sha256/sha512.**
2. **Decompress + untar** in Rust: `flate2` (gzip) + `tar`. Do **not** shell out to
   `tar.exe`. Iterate entries yourself so you can handle the traps below per-entry.
3. **Per-entry handling** (this is where naïve extraction breaks):
   - **Symlinks:** the tarball is full of them (`/bin/sh → /bin/busybox`, `/lib` links,
     etc.). Store as either a real NTFS symlink (needs privilege/Dev Mode) **or** —
     recommended — a **WSL-style `IO_REPARSE_TAG_LX_SYMLINK` (0xA000001D)** reparse
     point, or simplest for a first cut, a small file tagged in metadata whose contents
     are the target, resolved by *our* translator (§5.2). Never let extraction follow
     them.
   - **Hard links:** tar stores later ones as links to an earlier entry; copy or
     `CreateHardLinkW`.
   - **Special files** (character/block devices, FIFOs in `/dev`): can't exist on NTFS.
     Record them as **`$LXDEV` metadata + LX reparse tag** (`IO_REPARSE_TAG_LX_CHR`
     0x80000025, `_LX_BLK` 0x80000026, `_LX_FIFO` 0x80000024, `_AF_UNIX` 0x80000023) —
     or just synthesize `/dev` at runtime (§5.3) and skip them at extract time.
   - **Permissions / ownership:** tar carries uid/gid/mode. Persist them as WSL EAs
     `$LXUID`,`$LXGID`,`$LXMOD` (§8) so `ls -l` inside the guest is faithful and the
     tree is WSL-compatible.
   - **Reserved names & illegal chars:** Linux allows filenames Windows forbids —
     `aux`, `con`, `nul`, `prn`, `com1`…, trailing dots/spaces, and `: \ * ? " < > |`.
     Alpine's base rootfs is mostly clean, but handle them: open with the `\\?\` prefix
     to bypass Win32 name munging, and have an escaping scheme (e.g. WSL's: encode
     illegal chars as `#XXXX`). ⚠ Test after extraction with a full `find`.
   - **Case collisions:** two entries differing only in case need the parent dir marked
     case-sensitive (§8) *before* the second is created.
4. **Layout.** Extract to e.g. `%LOCALAPPDATA%\chroot-win\roots\alpine-3.24\`. That
   directory is the rootfs the backends operate on.

---

## 8. Faithful metadata on NTFS — reuse the WSL encoding

To make the extracted tree behave like a Linux FS (and stay WSL-inspectable), store
Linux attributes exactly as WSL's DrvFs "metadata" mode does — a documented-by-reverse-
engineering convention, not our invention:

- **NTFS Extended Attributes** on each file: `$LXUID` (u32 uid), `$LXGID` (u32 gid),
  `$LXMOD` (u32 mode incl. type bits, e.g. `0100755`), `$LXDEV` (dev_t for device
  nodes). Read/write via `NtQueryEaFile`/`NtSetEaFile` (⚠ the Win32 `…EA…` surface is
  thin; use the Nt* calls).
- **Reparse tags** for non-regular files so type is known without reading EAs:
  `IO_REPARSE_TAG_LX_SYMLINK 0xA000001D`, `_AF_UNIX 0x80000023`, `_LX_FIFO 0x80000024`,
  `_LX_CHR 0x80000025`, `_LX_BLK 0x80000026`. ⚠ These tag values are widely observed
  but not officially documented — confirm against a live WSL-created file before
  relying on the exact byte layout of the reparse buffer.
- **Case sensitivity:** as you `mkdir` each directory during extraction, set it
  case-sensitive: `fsutil file setCaseSensitiveInfo <dir> enable`, or programmatically
  `NtSetInformationFile(FileCaseSensitiveInformation, FILE_CS_FLAG_CASE_SENSITIVE_DIR)`,
  or open children with `FILE_FLAG_POSIX_SEMANTICS`. It is **not inherited**, so do it
  per directory. Requires the NTFS per-dir case-sensitivity feature to be enabled on
  the machine (it is, wherever WSL is; otherwise `fsutil` can enable it). ⚠

Doing this means your `elf`/`pe` backends can present correct `stat()` results and an
`ls -l` that matches Linux, and a user can still poke the tree from WSL if they have it.

---

## 9. Recommended architecture for the new tool (Rust, 0BSD)

Reuse LinFS's crate/trait shapes where they fit; drop everything FS-driver- and
GUI-related.

```
chroot-win/                       # cargo workspace, 0BSD, x86_64 Windows first
├── Cargo.toml                    # workspace
├── crates/
│   ├── cw-core/                  # Error/Result, Root translator, bind map  (from linfs-core + linfs-chroot)
│   │   └── src/{error.rs, root.rs, bind.rs, meta.rs}   # meta.rs = LX EA/reparse encoding
│   ├── cw-nt/                    # thin NT/Win32 FFI: device map, object dir/symlink,
│   │   │                         #   VirtualAllocEx/WriteProcessMemory/NtQueueApcThread,
│   │   └── src/{devmap.rs, objdir.rs, inject.rs, casesens.rs, ea.rs}
│   ├── cw-rootfs/                # download + verify + extract Alpine tarball
│   │   └── src/{fetch.rs, extract.rs}       # flate2 + tar + meta.rs
│   ├── cw-exec/                  # pluggable backends behind one trait
│   │   └── src/{lib.rs, pe.rs, wsl.rs, elf/…}
│   │        # trait Backend { fn spawn(&self, root:&Root, argv:&[String], env, tty) -> Result<ExitCode> }
│   ├── cw-elf/                   # Tier 3: ELF64 loader + syscall emulator (the big one)
│   │   └── src/{loader.rs, auxv.rs, dispatch.rs, syscalls/*.rs, mem.rs, task.rs}
│   ├── cw-term/                  # ConPTY front-end  (upgrade of linfs-terminal/pty.rs)
│   │   └── src/pty.rs
│   └── cw-cli/                   # the `chroot-win` binary
│       └── src/main.rs
└── reference_attachments/        # this repo's stripped prior art (read-only)
```

Dependencies, kept minimal (aligns with "as little dependency as possible"):
`windows`/`ntapi` (FFI), `flate2` + `tar` (rootfs), `iced-x86` (only if Tier 3 uses
instruction rewriting), `clap` (CLI), `anyhow`/`thiserror`. No tokio/axum/egui/WinFSP
(all LinFS baggage). No C/C++.

Backend trait (the pluggability that lets Tiers ship independently):

```rust
pub trait Backend {
    fn spawn(&self, root: &Root, argv: &[String], env: &[(String,String)],
             cwd: &str, tty: Option<&Pty>) -> cw_core::Result<i32>;
}
```

`pe::Backend` uses §3; `wsl::Backend` uses §4.1; `elf::Backend` uses §4.2. The CLI
picks one with `--backend {auto|elf|wsl|pe}` (default `auto`: `elf` if built and the
target is ELF, else `wsl` if present, else error with a clear message).

---

## 10. CLI design (match `chroot`/`proot` muscle memory)

```
chroot-win pull alpine [--version 3.24] [--dir <path>]
      # fetch + verify + extract minirootfs to <path> (default LOCALAPPDATA)

chroot-win run <rootfs> [options] -- <program> [args...]
  -b, --bind <host>:<guest>      # proot-style bind mount (repeatable)
  -w, --cwd <guest-dir>          # initial working dir inside guest (default /)
      --backend auto|elf|wsl|pe  # execution backend (default auto)
      --env NAME=VALUE           # repeatable; else a sane default PATH etc.
  -0, --root-id                  # present uid/gid 0 to the guest (proot -0)
      # examples the POC must pass:
      #   chroot-win run ./alpine -- /bin/busybox cat /etc/alpine-release
      #   chroot-win run ./alpine -b C:\Users\me\src:/mnt/src -- /bin/sh
      #   chroot-win run ./alpine -- /bin/sh        # interactive, via ConPTY

chroot-win exec <rootfs> -- <program> [args...]     # alias of run for scripts
chroot-win list                                     # extracted rootfs on disk
```

Behavioural parity targets vs. the originals:

- `chroot(8)`: default program is the shell; program path is resolved *inside* the new
  root; cwd defaults to `/`.
- `proot(1)`: `-b`, `-w`, `-0`, and transparent access to bound host paths.

---

## 11. Security model — state it plainly

- The device-map chroot is a **filesystem-view** mechanism, **not a security sandbox**.
  A hostile *native* (PE) process in the jail can set its own device map, open
  `\GLOBAL??` devices you didn't shadow, or use raw NT paths to escape. The airesoft
  readme concedes "no ultimate guarantee that a rooted process will stay rooted."
  **Document this.** For a cooperative Linux userland (the POC) it is fine.
- The `elf` backend is, paradoxically, *more* confineable: guest tasks make no NT
  syscalls directly — every guest syscall is *your* code, so you decide what host
  resources exist. That is the path to real isolation later (deny-by-default host FS,
  no bind unless asked).
- Harden the jail object directory's DACL (§3.1 `SetEveryoneReadSD`) so other users
  can't inject symlinks into a running jail.
- Never silently run a process whose `ProcessDeviceMap` set failed — terminate it
  (airesoft does; copy that).
- 0BSD: keep the tree free of copied third-party code. The airesoft C++ has **no
  explicit OSS license** — re-implement its *techniques* from the API descriptions in
  this document; do not paste its source. LinFS is MIT — attribute if you lift code
  verbatim, or re-implement to stay cleanly 0BSD.

---

## 12. Build milestones (ship value early)

| # | Milestone | Backend | Proves |
|---|-----------|---------|--------|
| M0 | `pull alpine` — download, verify sha, extract with symlink/perm/case handling (§7–8) | — | Rootfs on disk, faithful metadata |
| M1 | Device-map chroot of a **PE** process (§3.3), single process | `pe` | The rooting primitive works, no driver/admin |
| M2 | `Root` translator + `--bind` + synthetic `/dev`,`/proc` (§5) with tests from `root.rs` | — | Correct, escape-proof path logic |
| M3 | `wsl` backend runs `/bin/sh` in the extracted rootfs | `wsl` | End-to-end Alpine userland (compat yardstick) |
| M4 | `elf` loader runs a **static** musl `busybox` for `cat /etc/alpine-release` (≈15 syscalls) | `elf` | Self-contained ELF execution exists |
| M5 | `elf` grows to an interactive `/bin/sh` over ConPTY; dynamic musl via `PT_INTERP` | `elf` | Real "proot for Windows" — the goal |
| M6 | PE child-propagation injector (§3.4) *if* multi-process PE payloads are needed | `pe` | Whole-tree PE jailing |

The POC "does everything chroot/proot do on Alpine" is **M3 (compat) + M5
(independent)**. M1–M2 are the honest, quick wins; M4–M5 are the multi-stage core.

---

## 13. Accuracy caveats — double-check these before relying on them

Everything marked ⚠ above, plus:

1. **`ProcessDeviceMap` set-form signature.** airesoft passes `&hDir, sizeof(hDir)`
   (a bare `HANDLE`), *not* the full `PROCESS_DEVICEMAP_INFORMATION`. Confirm on your
   target Windows build; some references model only the query union.
2. **WoW64 32→64 device-map bug.** Build 64-bit only; re-test the assumption.
3. **Bind Link availability & semantics** (Win11 ≥ 25314, admin, system-wide,
   persistent-until-reboot). Verify build number and flag behaviour against `bindlink.h`
   / the MS sample before depending on it.
4. **LX reparse tag byte layouts** (0xA000001D etc.) are reverse-engineered, not
   documented — validate against files a live WSL creates.
5. **NTFS per-directory case sensitivity** must be enabled on the host and is not
   inherited; behaviour differs if the feature is off.
6. **Alpine rootfs filename/version** — resolve from `latest-releases.yaml`; do not
   hardcode `3.24.1`.
7. **ELF syscall set** — the ~40-call list in §4.2 is a starting estimate from typical
   busybox; instrument the real Alpine `busybox`/`apk` runs and expand from evidence.
8. **`ChrootHelp.dll` behaviour** is inferred from the injector + `WheresTheRest.txt`
   (its source was withheld). The injector mechanics (asm stubs, APC) are fully present
   and trustworthy; the DLL's exact hooking policy is reconstructed.
9. **musl dynamic-linking path** — prefer loading the static-PIE `ld-musl` interpreter
   and letting it self-link over writing your own dynamic linker; validate `auxv`
   contents, which musl is picky about.

---

## 14. Reference map — where each claim comes from

| Claim / mechanism | Source in `reference_attachments/` | External corroboration |
|---|---|---|
| Per-process device-map chroot, object dir + symlinks, DOS→device path, OBJ_INHERIT lifetime, DACL | `airesoft-chroot/src/directory.cpp`, `main.cpp`, `undeclared.h` | MS "Introduction to MS-DOS Device Names"; Project Zero, *Windows Drivers are Truely Tricky* (device map resolution order, per-session DosDevices, not-inherited) |
| Child propagation via injected DLL (VirtualAllocEx + APC + LdrLoadDll) | `airesoft-chroot/src/HelperProcess/main.cpp`, `loadcodex86.asm`, `loadcodex64.asm`, `ChrootHelp/WheresTheRest.txt`, `helper.h` | — |
| Jail limitations (KnownDLLs escape, can't clone Windows, registry timing, no ultimate containment) | `airesoft-chroot/readme.txt` | KnownDlls object-directory write-ups (tiraniddo.dev; TrustedSec "Object Overloading") |
| proot-style path translator: normalize, clamp `..`, longest-prefix binds | `linfs/linfs-chroot/src/root.rs` (+ its tests), `bind.rs`, `proc.rs` | proot(1) manual (chroot + `-b` + binfmt_misc, ptrace path rewriting) |
| Terminal/ConPTY, WSL bridge, embedded-busybox intent | `linfs/linfs-terminal/src/{pty.rs,wsl.rs,busybox.rs}`, `linfs/docs/LINFS_ARCHITECTURE.md` §7 | MS ConPTY docs |
| Trait shapes (FileSystem/Block/Error) | `linfs/linfs-core/src/{fs.rs,block.rs,error.rs}` | — |
| Bind Link API | — | MS Learn *Bindlink overview* + `CreateBindLink` (bindlink.h, admin, Win11 25314, shadow/anchorless/MERGED/READ_ONLY) |
| Server Silos as the container primitive | — | Quarkslab *Reversing Windows Container* I/II; Geoff Chappell ESILO |
| WSL NTFS metadata ($LX* EAs, LX reparse tags) | — | MS WSL `file-permissions.md`; observed LX tag values |
| NTFS per-dir case sensitivity | — | MS *Per-directory case sensitivity and WSL*; `fsutil setCaseSensitiveInfo` |
| Usermode ELF-on-Windows feasibility | `linfs/.../busybox.rs` (intent) | `trungnt2910/HelloElf` (loader + syscall handler + Zydis); "Emulate Linux syscalls on Windows"; WSL1 architecture |
| Alpine minirootfs source/versioning | — | `dl-cdn.alpinelinux.org/.../latest-releases.yaml` |

---

*End of document. The stripped references it relies on are in
[`./reference_attachments/`](./reference_attachments/README.md); an implementing agent
should not need the original archives.*
