use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Streaming SHA-256 of a file (bounded memory).
pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

pub type Baseline = BTreeMap<String, String>; // relative path -> sha256 hex

fn rel(root: &Path, p: &Path) -> String {
    p.strip_prefix(root)
        .unwrap_or(p)
        .to_string_lossy()
        .replace('\\', "/")
}

fn is_excluded(root: &Path, p: &Path, excludes: &[String]) -> bool {
    let r = rel(root, p);
    excludes.iter().any(|x| {
        let x = x.trim_end_matches('/');
        r == x || r.starts_with(&format!("{x}/")) || r.contains(x)
    })
}

fn walk(
    root: &Path,
    dir: &Path,
    excludes: &[String],
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    // NOTE: entry.file_type() does not follow links. Symlinks (incl.
    // Windows junctions/reparse points, reported as symlinks by
    // DirEntry::file_type on Unix and via metadata on Windows) and special
    // files are skipped entirely: following them could escape `root` and
    // hash arbitrary files outside the scanned tree (CWE-59).
    let mut entries: Vec<(PathBuf, std::fs::FileType)> = std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(|e| {
            e.ok()
                .and_then(|e| e.file_type().ok().map(|ft| (e.path(), ft)))
        })
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for (p, ft) in entries {
        if is_excluded(root, &p, excludes) || ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            walk(root, &p, excludes, out)?;
        } else if ft.is_file() {
            out.push(p);
        }
        // sockets/FIFOs/devices: skipped, never opened.
    }
    Ok(())
}

/// Hash every file under `root` (recursive, sorted). Unknown hashes are data,
/// never a malware verdict — this module only reports *change*.
pub fn create_baseline(root: &Path) -> Result<Baseline, String> {
    create_baseline_excluding(root, &[])
}

/// Baseline with path exclusions (relative prefixes or substrings, e.g. `target`, `*.log` dirs).
pub fn create_baseline_excluding(root: &Path, excludes: &[String]) -> Result<Baseline, String> {
    let mut files = Vec::new();
    walk(root, root, excludes, &mut files)?;
    let mut base = Baseline::new();
    for f in files {
        base.insert(rel(root, &f), sha256_file(&f)?);
    }
    Ok(base)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeKind {
    Added,
    Removed,
    Modified,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub path: String,
    pub kind: ChangeKind,
}

pub fn compare_baseline(root: &Path, baseline: &Baseline) -> Result<Vec<Change>, String> {
    compare_baseline_excluding(root, baseline, &[])
}

pub fn compare_baseline_excluding(
    root: &Path,
    baseline: &Baseline,
    excludes: &[String],
) -> Result<Vec<Change>, String> {
    let now = create_baseline_excluding(root, excludes)?;
    let mut changes = Vec::new();
    for (path, hash) in &now {
        match baseline.get(path) {
            None => changes.push(Change {
                path: path.clone(),
                kind: ChangeKind::Added,
            }),
            Some(old) if old != hash => changes.push(Change {
                path: path.clone(),
                kind: ChangeKind::Modified,
            }),
            _ => {}
        }
    }
    for path in baseline.keys() {
        if !now.contains_key(path) {
            changes.push(Change {
                path: path.clone(),
                kind: ChangeKind::Removed,
            });
        }
    }
    changes.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(changes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("vulncore-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn known_vector_and_change_detection() {
        let dir = tmp("integrity");
        let f = dir.join("a.txt");
        std::fs::write(&f, b"abc").unwrap();
        // FIPS 180-4 example: SHA-256("abc")
        assert_eq!(
            sha256_file(&f).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let base = create_baseline(&dir).unwrap();
        std::fs::write(&f, b"abcd").unwrap();
        std::fs::write(dir.join("b.txt"), b"new").unwrap();
        let changes = compare_baseline(&dir, &base).unwrap();
        assert!(changes.contains(&Change {
            path: "a.txt".into(),
            kind: ChangeKind::Modified
        }));
        assert!(changes.contains(&Change {
            path: "b.txt".into(),
            kind: ChangeKind::Added
        }));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_escape_is_not_followed() {
        let dir = tmp("integrity-link");
        let outside = tmp("integrity-outside");
        std::fs::write(outside.join("secret.txt"), b"outside").unwrap();
        std::os::unix::fs::symlink(outside.join("secret.txt"), dir.join("link.txt")).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("linkdir")).unwrap();
        std::fs::write(dir.join("real.txt"), b"real").unwrap();
        let base = create_baseline(&dir).unwrap();
        assert_eq!(base.len(), 1, "only the real file is baselined: {base:?}");
        assert!(base.contains_key("real.txt"));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&outside);
    }
}
