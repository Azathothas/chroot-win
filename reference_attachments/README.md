# reference_attachments — stripped source references

This directory holds **only** the source files that `../PROTOTYPE.md` cites. Both
projects were reduced to barebones: compiled binaries (`.exe`, `.dll`), IDE state
(`.suo`, `.vcproj`, `.sln`), the LinFS GUI/installer/filesystem-driver internals,
benchmarks, and unrelated crates were removed. What remains is the code an agent
needs to read to verify the claims in the prototype document.

Nothing here is required to *build* the new tool — it is evidence and prior art.
Treat every file as **read-only reference**, not a dependency.

---

## `airesoft-chroot/` — "Chroot for Windows" v2.0 (© airesoft, C++)

The real, working Windows chroot this project is inspired by. Downloaded from
`https://www.airesoft.co.uk/files/chroot.7z`. This is the canonical demonstration
that a genuine per-process filesystem-root swap is possible on stock Windows with
**zero drivers** using the NT object manager's per-process **device map**.

Key files (all under `src/`):

| File | Why it matters |
|------|----------------|
| `main.cpp` | Arg parsing, `CreateProcess(CREATE_SUSPENDED)`, then `NtSetInformationProcess(ProcessDeviceMap)` — the core chroot act (`RunCommand`). |
| `directory.cpp` / `directory.h` | Builds the private object directory `\BaseNamedObjects\ChrootDir<pid>`, points every non-kept drive letter at the jail via `NtCreateSymbolicLinkObject`, `QueryDosDevice` DOS→device-path translation, `OBJ_INHERIT` handle-lifetime trick, DACL hardening. **The heart of the technique.** |
| `undeclared.h` / `undeclared.cpp` | Hand-declared NT structs/prototypes: `OBJECT_ATTRIBUTES`, `PROCESS_DEVICEMAP_INFORMATION`, `ProcessDeviceMap`, `NtCreateDirectoryObject`, `NtCreateSymbolicLinkObject`. Copy these declarations. |
| `HelperProcess/main.cpp` + `loadcodex86.asm` / `loadcodex64.asm` | The child-propagation injector: `VirtualAllocEx` + `WriteProcessMemory` + `NtQueueApcThread` runs a tiny asm stub that calls `LdrLoadDll` to load the helper DLL into each new child so the jail survives across the process tree. |
| `ChrootHelp/WheresTheRest.txt` | Author's note describing what the (proprietary, **not shipped**) `ChrootHelp.dll` does: propagate the device map to grandchildren + redirect the registry. This is the spec for the piece you must re-implement. |
| `registry.cpp` / `registry.h` | Optional registry-view redirection (`-r` family). Out of scope for the Alpine POC; kept for completeness. |
| `user.cpp` / `user.h` | Run-as-anonymous/other-user (`CreateProcessWithTokenW` / `WithLogonW`). Optional. |
| `readme.txt` | Original usage + the author's own list of limitations (KnownDlls, can't clone Windows, registry timing). Read it. |

> Note: `ChrootHelp.dll`'s source is intentionally absent from the original release
> (see `WheresTheRest.txt`). The prototype re-derives its behaviour from the injector
> stub, `helper.h`, and the readme.

## `linfs/` — "LinFS" (abandoned Rust toolkit, MIT)

A previous agent's much larger "mount Linux filesystems on Windows" project. Almost
all of it (ext4/xfs/btrfs drivers, WinFSP mount, GUI) is **out of scope**. We keep it
for three reusable ideas and its trait shapes:

| File | Why it matters |
|------|----------------|
| `linfs-chroot/src/root.rs` | A **proot-style logical path translator**: clamps `..` at `/`, resolves host bind mounts by longest-prefix. This is the model for our userspace path-rewriting layer (the "proot" half). Well-tested; copy the algorithm. |
| `linfs-chroot/src/bind.rs`, `proc.rs` | Stubs marking where `--bind` and synthetic `/proc`,`/dev` belong. |
| `linfs-terminal/src/pty.rs` | Process/stdio plumbing + notes on the ConPTY (`CreatePseudoConsole`) upgrade path. |
| `linfs-terminal/src/wsl.rs` | The WSL-bridge fallback (`wsl … chroot /mnt/…`) for full ELF compatibility. |
| `linfs-terminal/src/busybox.rs` | One-line stub: the intended embedded-busybox + ELF-loader tier (never implemented). |
| `linfs-core/src/{fs.rs,block.rs,error.rs}` | Clean `FileSystem` / `Block` / `Error` trait shapes to reuse verbatim. |
| `docs/LINFS_ARCHITECTURE.md` | Full architecture writeup; §6 (chroot), §7 (terminal), §11 (security) are the relevant sections. Note: aspirational — much was never built. |
| `README.md` | Project overview; treat feature claims as *intended*, not *shipped*. |

**Licensing:** LinFS is MIT (see its `Cargo.toml`). The airesoft code is the author's
own release with no explicit OSS license — study it as prior art / clean-room
reference; do **not** copy its code verbatim into a 0BSD project. Re-implement the
*techniques* from the API calls and this document, not by pasting C++.
