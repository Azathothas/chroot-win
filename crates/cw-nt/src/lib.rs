//! The Windows surface chroot-win needs, hand-declared.
//!
//! Nothing here depends on a third-party crate: the NT object-manager routines
//! are not in any public header anyway, and the Win32 subset we use is small
//! enough that declaring it costs less than a dependency. See
//! `PROTOTYPE.md` "Dependency policy".
//!
//! # Layout
//!
//! Buffer *layouts* — extended attributes, reparse points, path forms — live in
//! modules compiled on every host, so their byte-level correctness is unit
//! tested on Linux CI. The calls that consume them are `#[cfg(windows)]`.
//! Building this crate on a non-Windows host is therefore useful, not merely
//! tolerated.
//!
//! | module | portable | what it is |
//! |---|---|---|
//! | [`ea`] | yes | `FILE_FULL_EA_INFORMATION` encode/decode |
//! | [`reparse`] | yes | `REPARSE_DATA_BUFFER` for the LX file types |
//! | [`path`] | yes | Win32 / extended / NT-device path forms |
//! | [`types`] | yes | NT structs and constants |
//! | [`probe`] | report types only | runtime verification of the design's assumptions |
//! | [`sys`] | no | raw entry points |
//! | [`handle`] | no | owning `HANDLE` wrapper |
//! | [`devmap`] | no | the per-process device map — the rooting primitive |
//! | [`fs`] | no | case sensitivity, EAs, reparse points |

pub mod ea;
pub mod path;
pub mod probe;
pub mod reparse;
pub mod types;

#[cfg(windows)]
pub mod devmap;
#[cfg(windows)]
pub mod fs;
#[cfg(windows)]
pub mod handle;
#[cfg(windows)]
pub mod sys;

pub use probe::{Check, Verdict};

/// Whether this build can actually create a jail.
///
/// Used by the CLI to give one clear message instead of a pile of missing
/// symbols when the tool is built for the wrong host.
pub const fn is_supported_host() -> bool {
    cfg!(windows)
}
