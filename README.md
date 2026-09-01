# chroot-win

A true `chroot`/`proot` for Windows, in userspace. No kernel driver, no
administrator rights, no WSL, no third-party crates. `0BSD`.

> **Status: M0 complete.** Authenticated Alpine rootfs download and faithful
> NTFS extraction are live and verified on Windows; neither execution backend
> is finished, and the PE device-map prerequisite currently fails its
> behavioral probe. See
> [`PROTOTYPE.md`](./PROTOTYPE.md) — the single, standalone document that
> specifies the whole project, records what is verified, and says exactly where
> to start.

```
chroot-win [OPTION]... NEWROOT [COMMAND [ARG]...]
```

Same shape, flags, defaults and exit codes as coreutils `chroot(8)`, plus
`proot(1)`'s `-b/--bind`, `-w/--cwd`, `-0/--root-id`, `-i/--change-id`, `-R`,
`-S` and friends. It is called `chroot-win`, never `chroot`, so it cannot shadow
an MSYS2 or Cygwin `chroot` already on `PATH`.

## Goals it will not trade away

1. CLI parity with coreutils `chroot(8)` — nothing new to learn.
2. `proot(1)`'s extra flags on top, where they do not collide.
3. Basic safety: `rm -rf /` inside the jail must not touch the host.
4. Pure userspace, so it is portable everywhere Windows runs.
5. The binary is `chroot-win`.
6. The proof of concept runs Alpine on a stock GitHub `windows-latest` runner —
   **no WSL, WinFSP, Podman, MSYS2 or QEMU**, at all.

## Build and test

```sh
cargo test                                    # 163 tests on Windows at this checkpoint
cargo check --target x86_64-pc-windows-msvc   # typecheck the Windows code
cargo run -p cw-cli -- probe                  # verify the design on a real machine
cargo run -p cw-cli -- pull alpine --dir ROOT # authenticated M0 rootfs extraction
cargo run -p cw-cli -- --help
```

Most of the tree is deliberately host-independent — path translation, metadata
encoding, ELF parsing, gzip, CLI parsing — so it is developed and tested on
Linux CI, with only the NT calls behind `#[cfg(windows)]`.

## Layout

| Crate | What |
|---|---|
| `cw-core` | Errors and Linux errnos, the guest→host path translator, WSL-compatible metadata encoding, safety guards |
| `cw-nt` | The NT/Win32 surface: per-process device map, extended attributes, reparse points, case sensitivity, and `probe` |
| `cw-rootfs` | WinHTTP fetch, SHA-256, gzip/DEFLATE, tar parsing, and guarded NTFS extraction |
| `cw-elf` | ELF64 parsing and static loading, the initial stack, permission-checked guest memory, a bounded interpreter, and the syscall table |
| `cw-cli` | The `chroot-win` binary |

## M0 evidence

On 2026-09-01, `pull alpine` selected the official Alpine 3.24.1 x86_64
minirootfs, authenticated all 3,698,422 bytes against SHA-256
`41f73e3cf5fa919b8aa5ca6b30dc48f0da2720776d7423e2a7748211456fe081`,
and published a fresh rootfs containing 84 regular files, 96 directories, and
335 LX symlinks. `/etc/alpine-release` reads `3.24.1`; regular-file and
directory `$LX*` EAs round-trip; the root is case-sensitive; and `/bin/sh` is
an `IO_REPARSE_TAG_LX_SYMLINK` targeting `/bin/busybox`.

`reference_attachments/` holds stripped prior art, read-only. It is evidence,
not a dependency.

## M3 evidence

The portable Strategy B test maps a static x86-64 ELF at `0x400000`, enters at
`0x401000`, builds its Linux ABI stack, and interprets it through the first
observed `write(1, 0x401018, 24)`. The captured guest buffer is exactly
`hello from a mapped ELF\n`; no guest instruction or pointer is executed by or
exposed to the Windows kernel. M4 will turn that observed call into real syscall
dispatch and expand the decoder from real static-musl and busybox traces.

M4 has started: a second black-box test loads a static ELF through the public
API, copies its guest `write` buffer into a host adapter, resumes the task, and
observes `exit(7)`, capturing exactly `hello end to end\n`. The remaining M4
syscalls and real static-musl/busybox instruction coverage are not complete.

The loader also accepts static PIE (`ET_DYN` without `PT_INTERP`). Against a
signature- and datahash-verified Alpine `busybox-static-1.37.0-r31`, it maps the
real image and fails closed at the first not-yet-decoded instruction
(`48 31 ed`, `xor rbp, rbp`). That trace is the evidence source for expanding
the interpreter; BusyBox execution is not yet claimed.

## License

[0BSD](./LICENSE) — public-domain-equivalent, no strings.
