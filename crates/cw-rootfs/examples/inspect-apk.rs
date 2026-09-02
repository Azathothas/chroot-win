//! Read-only evidence tool for Alpine APK v2 multipart archives.

use std::error::Error;
use std::path::PathBuf;

use cw_rootfs::inflate::gunzip_members;
use cw_rootfs::sha256::{hex, Sha256};
use cw_rootfs::tar;

fn main() -> Result<(), Box<dyn Error>> {
    let path = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .ok_or("usage: inspect-apk <package.apk>")?;
    let package = std::fs::read(&path)?;
    println!("package={} bytes={}", path.display(), package.len());

    let members = gunzip_members(&package)?;
    println!("members={}", members.len());
    for (index, member) in members.iter().enumerate() {
        let compressed = &package[member.compressed.clone()];
        println!(
            "member[{index}] range={}..{} compressed_sha256={} data_bytes={}",
            member.compressed.start,
            member.compressed.end,
            hex(&Sha256::digest(compressed)),
            member.data.len()
        );
        for entry in tar::parse(&member.data)? {
            let name = String::from_utf8_lossy(&entry.path);
            println!("member[{index}] entry={name} bytes={}", entry.data.len());
            if entry.path.starts_with(b".SIGN.") {
                println!("signature_hex={}", hex(&entry.data));
            }
            if entry.path == b".PKGINFO" {
                println!("--- .PKGINFO ---");
                print!("{}", String::from_utf8_lossy(&entry.data));
                if !entry.data.ends_with(b"\n") {
                    println!();
                }
                println!("--- end .PKGINFO ---");
            }
        }
    }
    Ok(())
}
