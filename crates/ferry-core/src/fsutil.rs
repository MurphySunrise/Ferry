//! File helpers for the data directory.
//!
//! The core may run as root (the TUN service) while the data directory belongs
//! to the user, so everything written there is handed back to the directory's
//! owner; otherwise the user-mode core could no longer update its own files.

use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

fn give_to_owner_of(reference: &Path, path: &Path) {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    if let Ok(meta) = std::fs::metadata(reference) {
        let _ = std::os::unix::fs::chown(path, Some(meta.uid()), Some(meta.gid()));
    }
}

pub fn create_dir_all(path: &Path) -> io::Result<()> {
    if path.is_dir() {
        return Ok(());
    }
    // Find the nearest existing ancestor to copy ownership from.
    let existing = path.ancestors().find(|p| p.is_dir()).map(Path::to_path_buf);
    std::fs::create_dir_all(path)?;
    if let Some(existing) = existing {
        let mut current = path;
        while current != existing {
            give_to_owner_of(&existing, current);
            match current.parent() {
                Some(p) => current = p,
                None => break,
            }
        }
    }
    Ok(())
}

/// Writes atomically: a temporary file in the same directory, then a rename.
pub fn write(path: &Path, contents: &[u8]) -> io::Result<()> {
    write_mode(path, contents, 0o644)
}

pub fn write_private(path: &Path, contents: &[u8]) -> io::Result<()> {
    write_mode(path, contents, 0o600)
}

fn write_mode(path: &Path, contents: &[u8], mode: u32) -> io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    create_dir_all(dir)?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = dir.join(format!(".{name}.tmp{}", std::process::id()));
    std::fs::write(&tmp, contents)?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
    give_to_owner_of(dir, &tmp);
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_and_replaces() {
        let dir = std::env::temp_dir().join(format!("ferry-fsutil-{}", std::process::id()));
        let file = dir.join("nested/a.txt");
        write(&file, b"one").unwrap();
        write_private(&file, b"two").unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"two");
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_dir(file.parent().unwrap()).unwrap().count(), 1, "no temp file left");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
