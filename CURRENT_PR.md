# Current draft PR #1 handoff

> This is the canonical operational handoff for
> [Azathothas/chroot-win PR #1](https://github.com/Azathothas/chroot-win/pull/1).
> It is intentionally standalone. Read this file before resuming work, then use
> `PROTOTYPE.md` for the full design rationale. Keep this document, the draft PR
> body, and the single marked PR handoff comment synchronized at every session
> checkpoint.

## Repository and PR identity

- Repository: `Azathothas/chroot-win`
- Local workspace: `C:\Users\AjamX\Downloads\chroot-windows`
- Working branch: `chatgpt-5.6-sol-independent-poc`
- Base branch: `main`
- PR: <https://github.com/Azathothas/chroot-win/pull/1>
- Required state: **draft** until the Alpine M4 showcase is genuinely complete
- Current title: `Draft: authenticated Alpine rootfs and static ELF interpreter`
- Recent logical checkpoints:
  - `8afd856` — add the Root-backed read-only open syscall adapter
  - `a69837a` — advance BusyBox interpreter coverage to its first filesystem call
  - `aa358a2` — advance real static BusyBox interpreter coverage
  - `1815efe` — harden reviewed input boundaries
  - `eb484fd` — document the live PR handoff and cyclic checkpoint contract
- Always discover the current tip with `git rev-parse HEAD`; do not treat a hash
  embedded in a handoff document as self-referential truth.

## What this project is

`chroot-win` is a zero-third-party-crate, 0BSD userspace implementation of the
observable `chroot(8)`/`proot(1)` model on stock Windows. It must not require
administrator rights, a kernel driver, WSL, WinFSP, Podman, Docker, MSYS2,
QEMU, or an installed compatibility environment. The POC acceptance test runs
Alpine's own BusyBox on a stock GitHub `windows-latest` runner through this
repository's ELF loader, x86-64 interpreter, Linux syscall personality, and
guest-rooted path adapter.

The non-negotiable safety rule is that every guest filesystem path goes through
`cw_core::Root`; no guest pointer is ever handed to Windows; unimplemented
behavior fails explicitly with a milestone or Linux `ENOSYS`.

## What PR #1 contains

- **M0 complete:** HTTPS Alpine inventory/archive fetch through WinHTTP,
  SHA-256 verification, dependency-free gzip/DEFLATE and tar parsing, guarded
  fresh-target NTFS extraction, WSL-compatible `$LX*` metadata, LX symlinks,
  case sensitivity, and atomic publication.
- **M1 honestly blocked:** private NT device-map construction is observable,
  but the behavioral child probe does not root raw NT/Win32 path lookup on this
  host. Do not claim the PE backend works and never resume an intended jailed
  child after map failure.
- **M2 foundations:** guest path normalization, bind precedence, symlink
  resolution, `..` clamping, safety guards, and metadata encoding are tested;
  live `/proc`, `/dev`, and backend filesystem wiring remain.
- **M3 complete:** ELF64 parsing, static `ET_EXEC`/PIE loading, Linux initial
  stack and auxv, checked sparse guest memory, bounded CPU abstraction, syscall
  observation, and a synthetic end-to-end write/exit runtime test.
- **M4 in progress:** a real authenticated Alpine static BusyBox now executes
  17,467 interpreted instructions and reaches its first filesystem syscall.

## Authenticated evidence

### Alpine minirootfs

- Version: Alpine 3.24.1 x86_64
- Compressed bytes: 3,698,422
- SHA-256:
  `41f73e3cf5fa919b8aa5ca6b30dc48f0da2720776d7423e2a7748211456fe081`
- Published tree: 84 regular files, 96 directories, 335 LX symlinks
- `/etc/alpine-release`: `3.24.1`
- `/bin/sh`: `IO_REPARSE_TAG_LX_SYMLINK`, version 2, target `/bin/busybox`

### BusyBox static M4 artifact

- Package: `busybox-static-1.37.0-r31.apk`
- APK SHA-256:
  `b0d6cfc585d7fdd12df359cc5d38d5e45894e9e9e78c4059eb41577d022ec734`
- APKINDEX Q1, Alpine RSA key `6165ee59`, and `.PKGINFO` datahash verified
- Extracted ELF: `target\m4-evidence\root\bin\busybox.static` (gitignored)
- ELF bytes: 1,038,696
- ELF SHA-256:
  `1690ed6db71fa35621537580135deb8de4f55f30a50d9d591050256e334cd8b9`
- Relocated entry: `0x55555556bcb9`
- `AT_PHDR`: `0x555555550040`

Reproduce the current bounded trace:

```powershell
cargo run -q -p cw-elf --example trace-elf -- target\m4-evidence\root\bin\busybox.static 250000 --argv0 /bin/busybox cat /etc/alpine-release
```

The tracer safely copies guest fd 1/2 write buffers through checked memory and
prints escaped data. It handles `arch_prctl(ARCH_SET_FS)` at instruction 11,118,
`set_tid_address` at 11,129, and the root identity query at 15,059. The saved
trace stops after 17,467 instructions at RIP `0x555555614d71` on Linux syscall
2, `open(path=0x7ffffffeffd1, flags=0x8000, mode=0)`. The guest path pointer is
not handed to the host. Runtime dispatch and the rooted host adapter now
implement this call, but the evidence tracer has not yet been connected to that
adapter, so the saved trace still stops before opening the file.

## Exact continuation point

Do not restart instruction work from the entry point. The next bounded task is:

1. Connect `trace-elf` to a persistent `RootFileSystem` rooted at
   `target\m4-evidence\root` and route the observed syscall 2 through the normal
   runtime dispatcher.
2. Preserve the returned guest descriptor across subsequent syscalls and resume
   the interpreter with the exact Linux return value.
3. Run the focused runtime/filesystem tests, then exactly one real BusyBox trace.
4. Record the next observed instruction/syscall blocker before continuing.
5. Implement the next observed filesystem call (likely `read`, `fstat`, or
   `close`) only through the same adapter; validate guest output memory before a
   host read changes file-offset state.

The completed `80 ce 80` form uses the no-REX legacy byte namespace to select
DH, modifies only bits 8..15 of RDX, applies exact 8-bit logical flags, and
leaves surrounding bits and unrelated registers unchanged.

Continue filesystem activity through the runtime adapter backed by
`cw_core::Root`; add `openat`/`read`/`close` only when authentic trace evidence
reaches them.
M4 is complete only when BusyBox prints the extracted
`/etc/alpine-release`; reaching a high instruction count is evidence, not
acceptance.

## What the current session completed

### Interpreter/runtime progress

- Added `trace-elf <static-elf> [instruction-budget] [guest-arg ...]` with
  optional `--argv0` and checked/escaped guest stdout/stderr tracing.
- Corrected BusyBox argv to `/bin/busybox cat /etc/alpine-release`.
- Added observed x86-64 forms including EAX/register XCHG, REP STOSD, immediate
  shifts, AND forms, checked memory OR, ADC, REX byte stores, and CL-driven
  SHL/SHR/SAR.
- Added non-W REX register-direct `FF /0` INC, including extended-register
  selection, 32-bit zero-extension, exact arithmetic flags, and preserved CF.
- Added unprefixed `83 /1` checked-memory OR with signed imm8, disp32 addressing,
  exact-width writes, and 32-bit logical flags.
- Added non-W REX register-direct `84 /r` TEST with the REX low-byte namespace,
  extension-bit selection, no writeback, and 8-bit logical flags.
- Added non-W REX register-direct `38 /r` CMP with extended low-byte selection,
  no writeback, and exact 8-bit subtraction flags.
- Added unprefixed `09 /r` OR for 32-bit register and checked-memory
  destinations with exact-width writes and logical flags.
- Extended unprefixed checked-memory `83` with `/4` AND, including RIP-relative
  addressing, signed imm8, exact-width writes, and logical flags.
- Added unprefixed `8d /r` LEA with 64-bit effective-address computation,
  32-bit zero-extension, no dereference, and preserved flags.
- Added non-W REX `B8+rd id` MOV with extended destination selection, imm32
  decoding, zero-extension, preserved flags, and exact length accounting.
- Added non-W REX `39 /r` CMP with extended source/base selection, register or
  checked-memory destinations, no writeback, and 32-bit subtraction flags.
- Added near `0f 8e` JLE with signed rel32, exact `ZF || SF != OF` condition,
  preserved state, and taken/fallthrough coverage.
- Added unprefixed `2b /r` SUB with register or checked-memory sources,
  RIP-relative decoding, zero-extended 32-bit result, and subtraction flags.
- Extended the FS-prefix decoder with REX.W `2b /r` SUB through checked TLS
  memory, exact 64-bit flags, and no source writeback.
- Added non-W REX `90+rd` XCHG with extended peer selection, zero-extension of
  both 32-bit writes, preserved flags, and exact length accounting.
- Extended REX.W `63 /r` MOVSXD to checked memory sources with RIP-relative
  decoding, exact four-byte reads, sign-extension, and preserved flags.
- Added unprefixed register-direct `f7 /2,/3` NOT/NEG at 32-bit width with
  zero-extended writes, preserved NOT flags, and exact NEG subtraction flags.
- Added unprefixed `a9 id` TEST EAX, imm32 with exact no-writeback semantics,
  32-bit logical flags, and full immediate/length decoding.
- Added legacy no-REX AL/CL/DL/BL/AH/CH/DH/BH accessors and unprefixed `80 /1`
  OR for register or checked-memory destinations with exact 8-bit flags.
- Corrected exact-boundary instruction fetch behavior.
- Added the 8 MiB writable stack mapping.
- Added static-musl runtime calls for TLS, TID registration, and root identity.
- Advanced the real trace from early process entry to 17,467 instructions and
  the first filesystem syscall.
- Added bounded guest C-string copying and Linux syscall 2 dispatch; bad guest
  pointers return `EFAULT`, overlong paths return `ENAMETOOLONG`, and neither
  reaches the host adapter.
- Added a persistent read-only guest descriptor table whose paths are resolved
  exclusively through `cw_core::Root`, with the observed `O_LARGEFILE` flag,
  descriptor allocation, reads, closes, traversal clamping, and errno mapping.
- Added a Windows guest-link reader that accepts LX symlinks but fails closed on
  every other reparse type and on ambiguous metadata access failures.

### First full PR review and fixes

- Reject duplicate normalized archive paths before extraction; a duplicate
  hardlink can no longer reach copy fallback and overwrite an existing file.
- Make hardlink copy fallback use `create_new`.
- Check `WinHttpSetTimeouts` and validate the WinHTTP read count before slicing.
- Reject junk, overflow, and narrowing in tar numeric fields.
- Check stack string/vector arithmetic and address readers.
- Check ELF program-header offsets and virtual ranges.

### Additional independent review and fixes

- Require power-of-two ELF segment alignment.
- Check page-aligned ELF span rounding and `PT_INTERP` conversions/ranges.
- Make initial DEFLATE reservation arithmetic checked and fallible.
- Wait for terminated device-map probe children before deleting host markers,
  closing a teardown race.
- Fixed the non-Windows CLI build by gating the Windows-only device-map child
  dispatch. Restored CI's intended disabled M4 showcase gate and made the known
  M1 probe failure visible but non-blocking for unrelated draft work. Corrected
  the Windows help assertion to join PowerShell's native-output array before
  applying scalar regex checks.
- Rechecked extraction link graphs, guest-memory boundaries, WinHTTP handle
  ownership, M0 publication, ELF load/entry invariants, runtime pointer copying,
  and the full Windows device-map child lifecycle.

Residual design note: `inflate`/`gunzip` validate structure, checksums, and gzip
ISIZE, but do not yet accept an explicit decompressed-output budget. The actual
M0 path bounds and authenticates compressed bytes. Add a pervasive output
budget before advertising these functions as general hostile-input APIs.

## CodeGraph-first workflow

CodeGraph was initialized in this workspace. `.codegraph/.gitignore` is tracked;
the database and daemon/transient files are local and ignored.

At the start of every session:

```powershell
codegraph sync
codegraph status
```

Use `codegraph explore`, `codegraph node`, `codegraph callers`,
`codegraph impact`, `codegraph affected`, and `codegraph query` before any text
search or grep. If a format is not indexed (for example Markdown), or the graph
has already narrowed a large Rust file to a specific opcode/string, a targeted
`Select-String`/file read is acceptable afterward. Never use grep as the first
source-discovery step.

## Validation at this checkpoint

The reviewed tree has 334 passing tests:

- `cw-cli`: 30
- `cw-core`: 45
- `cw-elf`: 196 unit + 1 integration
- `cw-nt`: 38
- `cw-rootfs`: 24

The last permitted live trace reached 17,467 instructions and identified the
exact filesystem boundary recorded above. No additional trace was run after the
filesystem adapter was added because the session ended before tracer wiring;
the exact evidence-producing continuation is recorded above.

Both full PR review passes and every close-session command below passed on
2026-09-02.

Required close-session validation:

```powershell
cargo fmt --all -- --check
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo check --workspace --all-targets --target x86_64-unknown-linux-gnu
cargo check --workspace --all-targets --target x86_64-pc-windows-msvc
git diff --check
```

Also run `codegraph sync`, inspect `codegraph affected` for changed source, and
verify `git status --short` is clean after the final commit.

## Cyclic save/end-session rule

Whenever the user says **save current progress**, **checkpoint**, **end the
session**, **stop**, or equivalent, execute this cycle before yielding:

1. Finish the bounded task already in flight; do not start another feature.
2. Synchronize CodeGraph and capture the exact continuation instruction/state.
3. Review the whole PR delta against `main` once, then perform a second
   independent pass over security boundaries, unchecked arithmetic/FFI, resource
   lifecycle, tests, documentation, and cross-crate invariants. Fix findings.
4. Run the complete validation block above and any focused/live evidence needed
   to support changed claims.
5. Update `CURRENT_PR.md`, `README.md`, and relevant `PROTOTYPE.md` sections so
   counts, evidence, known gaps, and the exact next task are current.
6. Commit in logical checkpoints. The final worktree must be clean.
7. Push the branch. Update PR title/body to match current scope and keep the PR
   in draft state.
8. Keep exactly one standalone handoff comment containing marker
   `<!-- chroot-win-current-pr-handoff -->`. On this first cleanup, delete every
   old PR issue comment and create the marked comment. On future checkpoints,
   PATCH that same marked comment in place; delete any stale duplicate comments,
   and never append a new session-by-session comment.
9. Verify remote head equals local head, the PR is draft, title/body are current,
   exactly one marked comment remains, and the local worktree is clean.

This cycle is part of the repository handoff contract and remains in force for
future agents.

## PR handoff comment maintenance

The comment must briefly state what the project is, what PR #1 contains, what
the current session did, and exactly where the next session starts. Its stable
marker is:

```html
<!-- chroot-win-current-pr-handoff -->
```

Discover/update it with `gh` rather than relying on a hardcoded numeric ID:

```powershell
gh api --paginate repos/Azathothas/chroot-win/issues/1/comments
gh api --method PATCH repos/Azathothas/chroot-win/issues/comments/COMMENT_ID --field body=@COMMENT_FILE
```

If the marker is missing, create one comment with `gh pr comment 1 --body-file`.
The PR body may mirror this document so the remote remains standalone even when
the repository is not checked out.
