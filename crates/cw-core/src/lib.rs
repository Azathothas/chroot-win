//! Portable core of chroot-win.
//!
//! Everything in this crate compiles and is tested on any host, which is
//! deliberate: the path translation and metadata encoding are where the
//! correctness bugs live, and they should not need a Windows machine to
//! exercise. Windows-only code lives in `cw-nt`.
//!
//! See `PROTOTYPE.md` for how these pieces fit together.

#![forbid(unsafe_code)]

pub mod error;
pub mod meta;
pub mod root;
pub mod safety;

pub use error::{Errno, Error, Result};
pub use meta::{FileKind, LxMeta};
pub use root::{Follow, LinkReader, Origin, Resolved, Root};
pub use safety::{check_host_path, is_contained, BindPolicy};
