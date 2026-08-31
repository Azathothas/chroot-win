//! An owning wrapper for a Windows `HANDLE`.

use crate::sys::{self, INVALID_HANDLE_VALUE};
use crate::types::HANDLE;

/// Closes its handle on drop.
///
/// Handles here are usually created with `OBJ_INHERIT` so a child process can
/// inherit them; [`OwnedHandle::into_raw`] releases ownership for the cases
/// where the child takes over the handle's lifetime.
#[derive(Debug)]
pub struct OwnedHandle(HANDLE);

// SAFETY: a HANDLE is a kernel object reference, valid in any thread of the
// process; nothing in this wrapper is thread-affine.
unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}

impl OwnedHandle {
    /// # Safety
    /// `h` must be a valid handle that this wrapper becomes responsible for
    /// closing, and must not be closed by anyone else.
    pub unsafe fn from_raw(h: HANDLE) -> Self {
        Self(h)
    }

    pub fn raw(&self) -> HANDLE {
        self.0
    }

    pub fn is_valid(&self) -> bool {
        !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE
    }

    /// Give up ownership; the caller must close the handle (or arrange for
    /// something else to).
    pub fn into_raw(self) -> HANDLE {
        let h = self.0;
        core::mem::forget(self);
        h
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if self.is_valid() {
            // SAFETY: we own this handle and have not handed it out; the
            // `is_valid` guard keeps CloseHandle away from NULL and
            // INVALID_HANDLE_VALUE, which it would otherwise fault on under a
            // debugger.
            unsafe { sys::CloseHandle(self.0) };
        }
    }
}
