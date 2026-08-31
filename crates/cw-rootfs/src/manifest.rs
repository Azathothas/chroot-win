//! Parser for Alpine's `latest-releases.yaml` inventory.

use cw_core::{Error, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub version: String,
    pub file: String,
    pub size: u64,
    pub sha256: String,
}

/// Select an x86-64 minirootfs, optionally at an exact version.
///
/// Alpine's inventory is deliberately simple YAML: a list of mappings with
/// scalar values. Parsing only that published schema avoids introducing a YAML
/// dependency while still rejecting missing or malformed authentication data.
pub fn select_alpine(yaml: &str, version: Option<&str>) -> Result<Release> {
    let mut records = Vec::<Vec<(&str, &str)>>::new();
    let mut current = Vec::new();
    for raw in yaml.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("- ").unwrap_or(line);
        if raw.trim_start().starts_with("- ") && !current.is_empty() {
            records.push(core::mem::take(&mut current));
        }
        if let Some((key, value)) = line.split_once(':') {
            current.push((key.trim(), unquote(value.trim())));
        }
    }
    if !current.is_empty() {
        records.push(current);
    }

    let mut candidates = Vec::new();
    for record in records {
        let get = |key: &str| record.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
        if get("flavor") != Some("alpine-minirootfs") || get("arch") != Some("x86_64") {
            continue;
        }
        let Some(file) = get("file") else { continue };
        let Some(release_version) = get("version") else {
            continue;
        };
        if version.is_some_and(|wanted| wanted != release_version) {
            continue;
        }
        let size = get("size")
            .ok_or_else(|| Error::malformed("Alpine release inventory", "minirootfs has no size"))?
            .parse::<u64>()
            .map_err(|_| {
                Error::malformed(
                    "Alpine release inventory",
                    "minirootfs size is not an integer",
                )
            })?;
        let sha256 = get("sha256").ok_or_else(|| {
            Error::malformed("Alpine release inventory", "minirootfs has no sha256")
        })?;
        if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::malformed(
                "Alpine release inventory",
                "minirootfs sha256 is not 64 hexadecimal digits",
            ));
        }
        candidates.push(Release {
            version: release_version.into(),
            file: file.into(),
            size,
            sha256: sha256.to_ascii_lowercase(),
        });
    }
    candidates.pop().ok_or_else(|| {
        Error::BadRootfs(match version {
            Some(v) => format!("Alpine x86_64 minirootfs version {v} was not found"),
            None => "Alpine x86_64 minirootfs was not found in the release inventory".into(),
        })
    })
}

fn unquote(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .or_else(|| value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
        .unwrap_or(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    const YAML: &str = r#"
- title: Alpine
  arch: x86_64
  version: 3.24.0
  flavor: alpine-standard
  file: alpine-standard.iso
  size: 99
  sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
- title: Alpine
  arch: x86_64
  version: 3.24.1
  flavor: alpine-minirootfs
  file: alpine-minirootfs-3.24.1-x86_64.tar.gz
  size: 3698422
  sha256: 41f73e3cf5fa919b8aa5ca6b30dc48f0da2720776d7423e2a7748211456fe081
"#;

    #[test]
    fn selects_only_the_x86_64_minirootfs() {
        let r = select_alpine(YAML, None).unwrap();
        assert_eq!(r.version, "3.24.1");
        assert_eq!(r.size, 3_698_422);
    }

    #[test]
    fn exact_version_must_exist() {
        assert!(select_alpine(YAML, Some("3.23.9")).is_err());
    }

    #[test]
    fn malformed_digest_is_rejected() {
        assert!(select_alpine(&YAML.replace("41f73e3c", "nope"), None).is_err());
    }
}
