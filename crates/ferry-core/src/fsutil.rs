//! File writes for the data directory.
//!
//! Every write goes to a fresh temporary file in the same directory and is
//! then renamed into place, so a reader never sees a half-written file. The
//! temporary file has an unpredictable name and is opened with
//! `O_EXCL | O_NOFOLLOW`: if anything already exists at that name, including a
//! symbolic link planted by another process, the write fails instead of going
//! through it. Ownership and mode are set through the open file, never by
//! path, for the same reason.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

pub fn create_dir_all(path: &Path) -> io::Result<()> {
    std::fs::create_dir_all(path)
}

/// Writes a file readable by everyone.
pub fn write(path: &Path, contents: &[u8]) -> io::Result<()> {
    write_with(path, contents, 0o644, None)
}

/// Writes a file only its owner can read.
pub fn write_private(path: &Path, contents: &[u8]) -> io::Result<()> {
    write_with(path, contents, 0o600, None)
}

/// Writes a file only its owner can read and, when running as root, gives it
/// to `owner`. Used for the API secret, which the desktop app has to read
/// while the core runs as a root service.
pub fn write_private_for(path: &Path, contents: &[u8], owner: Option<u32>) -> io::Result<()> {
    write_with(path, contents, 0o600, owner)
}

fn write_with(path: &Path, contents: &[u8], mode: u32, owner: Option<u32>) -> io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    create_dir_all(dir)?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = dir.join(format!(".{name}.{}.tmp", uuid::Uuid::new_v4().simple()));

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)?;
    let written = (|| {
        file.write_all(contents)?;
        // The mode given to open() is filtered by the umask; set it exactly.
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        if let Some(uid) = owner {
            std::os::unix::fs::fchown(&file, Some(uid), None)?;
        }
        Ok(())
    })();
    drop(file);
    written.and_then(|()| std::fs::rename(&tmp, path)).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

/// Whether `dir` is safe to use as the data directory of a root process:
/// owned by root and writable by nobody else. A root process that writes into
/// a directory someone else controls can be steered into writing elsewhere.
pub fn root_only_dir(dir: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(dir)?;
    Ok(meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o022 == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("ferry-fsutil-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn writes_and_replaces() {
        let dir = scratch("basic");
        let file = dir.join("nested/a.txt");
        write(&file, b"one").unwrap();
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o644);
        write_private(&file, b"two").unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"two");
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_dir(file.parent().unwrap()).unwrap().count(), 1, "no temp file left");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_symlink_at_the_destination_is_replaced_not_followed() {
        let dir = scratch("link");
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"untouched").unwrap();
        let target = dir.join("settings.json");
        std::os::unix::fs::symlink(&victim, &target).unwrap();

        write(&target, b"new").unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");
        assert!(!std::fs::symlink_metadata(&target).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn temp_names_cannot_be_guessed_and_do_not_collide() {
        let dir = scratch("names");
        let file = dir.join("a.txt");
        // Many concurrent writers of the same file: each gets its own temp
        // file, every write succeeds, and none is left behind.
        std::thread::scope(|s| {
            for i in 0..16u8 {
                let file = &file;
                s.spawn(move || write(file, &[i; 64]).unwrap());
            }
        });
        assert_eq!(std::fs::read(&file).unwrap().len(), 64);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn root_only_dir_rejects_ordinary_directories() {
        let dir = scratch("own");
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!root_only_dir(&dir).unwrap(), "a directory owned by the test user");
        assert!(root_only_dir(Path::new("/usr")).unwrap());
        assert!(root_only_dir(&dir.join("missing")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
