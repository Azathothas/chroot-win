//! HTTPS downloads through the WinHTTP component built into Windows.

use core::ffi::c_void;
use core::ptr;
use cw_core::{Error, Result};

type HInternet = *mut c_void;
const HTTPS_PORT: u16 = 443;
const ACCESS_TYPE_AUTOMATIC_PROXY: u32 = 4;
const FLAG_SECURE: u32 = 0x0080_0000;
const QUERY_STATUS_CODE: u32 = 19;
const QUERY_FLAG_NUMBER: u32 = 0x2000_0000;
const OPTION_REDIRECT_POLICY: u32 = 88;
const REDIRECT_DISALLOW_HTTPS_TO_HTTP: u32 = 2;

#[link(name = "winhttp")]
extern "system" {
    fn WinHttpOpen(
        agent: *const u16,
        access: u32,
        proxy: *const u16,
        bypass: *const u16,
        flags: u32,
    ) -> HInternet;
    fn WinHttpConnect(
        session: HInternet,
        server: *const u16,
        port: u16,
        reserved: u32,
    ) -> HInternet;
    fn WinHttpOpenRequest(
        connect: HInternet,
        verb: *const u16,
        object: *const u16,
        version: *const u16,
        referer: *const u16,
        accept: *const *const u16,
        flags: u32,
    ) -> HInternet;
    fn WinHttpSetOption(handle: HInternet, option: u32, buffer: *const c_void, length: u32) -> i32;
    fn WinHttpSetTimeouts(
        handle: HInternet,
        resolve: i32,
        connect: i32,
        send: i32,
        receive: i32,
    ) -> i32;
    fn WinHttpSendRequest(
        request: HInternet,
        headers: *const u16,
        headers_len: u32,
        optional: *const c_void,
        optional_len: u32,
        total_len: u32,
        context: usize,
    ) -> i32;
    fn WinHttpReceiveResponse(request: HInternet, reserved: *mut c_void) -> i32;
    fn WinHttpQueryHeaders(
        request: HInternet,
        level: u32,
        name: *const u16,
        buffer: *mut c_void,
        length: *mut u32,
        index: *mut u32,
    ) -> i32;
    fn WinHttpReadData(
        request: HInternet,
        buffer: *mut c_void,
        requested: u32,
        read: *mut u32,
    ) -> i32;
    fn WinHttpCloseHandle(handle: HInternet) -> i32;
}

struct Internet(HInternet);
impl Internet {
    fn new(raw: HInternet, call: &'static str) -> Result<Self> {
        if raw.is_null() {
            Err(cw_nt::sys::last_error(call))
        } else {
            Ok(Self(raw))
        }
    }
}
impl Drop for Internet {
    fn drop(&mut self) {
        unsafe {
            WinHttpCloseHandle(self.0);
        }
    }
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain([0]).collect()
}

/// Fetch one HTTPS resource with bounded memory use and a strict 200 response.
pub fn get(host: &str, path: &str, max_bytes: usize) -> Result<Vec<u8>> {
    if !path.starts_with('/') {
        return Err(Error::malformed("download URL", "path must start with /"));
    }
    let agent = wide("chroot-win/0.0.1");
    let session = Internet::new(
        unsafe {
            WinHttpOpen(
                agent.as_ptr(),
                ACCESS_TYPE_AUTOMATIC_PROXY,
                ptr::null(),
                ptr::null(),
                0,
            )
        },
        "WinHttpOpen",
    )?;
    if unsafe { WinHttpSetTimeouts(session.0, 30_000, 30_000, 30_000, 60_000) } == 0 {
        return Err(cw_nt::sys::last_error("WinHttpSetTimeouts"));
    }
    let server = wide(host);
    let connect = Internet::new(
        unsafe { WinHttpConnect(session.0, server.as_ptr(), HTTPS_PORT, 0) },
        "WinHttpConnect",
    )?;
    let verb = wide("GET");
    let object = wide(path);
    let request = Internet::new(
        unsafe {
            WinHttpOpenRequest(
                connect.0,
                verb.as_ptr(),
                object.as_ptr(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                FLAG_SECURE,
            )
        },
        "WinHttpOpenRequest",
    )?;
    let redirect = REDIRECT_DISALLOW_HTTPS_TO_HTTP;
    if unsafe {
        WinHttpSetOption(
            request.0,
            OPTION_REDIRECT_POLICY,
            (&redirect as *const u32).cast(),
            4,
        )
    } == 0
    {
        return Err(cw_nt::sys::last_error("WinHttpSetOption(redirect policy)"));
    }
    if unsafe { WinHttpSendRequest(request.0, ptr::null(), 0, ptr::null(), 0, 0, 0) } == 0 {
        return Err(cw_nt::sys::last_error("WinHttpSendRequest"));
    }
    if unsafe { WinHttpReceiveResponse(request.0, ptr::null_mut()) } == 0 {
        return Err(cw_nt::sys::last_error("WinHttpReceiveResponse"));
    }
    let mut status = 0u32;
    let mut status_len = 4u32;
    if unsafe {
        WinHttpQueryHeaders(
            request.0,
            QUERY_STATUS_CODE | QUERY_FLAG_NUMBER,
            ptr::null(),
            (&mut status as *mut u32).cast(),
            &mut status_len,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(cw_nt::sys::last_error("WinHttpQueryHeaders(status)"));
    }
    if status != 200 {
        return Err(Error::host_detail(
            "HTTP GET",
            status,
            format!("https://{host}{path}"),
        ));
    }
    let mut out = Vec::new();
    let mut chunk = [0u8; 64 * 1024];
    loop {
        let mut read = 0u32;
        if unsafe {
            WinHttpReadData(
                request.0,
                chunk.as_mut_ptr().cast(),
                chunk.len() as u32,
                &mut read,
            )
        } == 0
        {
            return Err(cw_nt::sys::last_error("WinHttpReadData"));
        }
        if read == 0 {
            break;
        }
        let read = usize::try_from(read)
            .map_err(|_| Error::malformed("HTTP response", "read count is too large"))?;
        if read > chunk.len() {
            return Err(Error::malformed(
                "HTTP response",
                format!(
                    "WinHTTP returned {read} bytes into a {} byte buffer",
                    chunk.len()
                ),
            ));
        }
        if out.len().saturating_add(read) > max_bytes {
            return Err(Error::malformed(
                "HTTP response",
                format!("exceeds {max_bytes} byte limit"),
            ));
        }
        out.extend_from_slice(&chunk[..read]);
    }
    Ok(out)
}
