//! Atomic file output (INTENT.md K7) and key file permission checks (INTENT.md K5).
//!
//! Output is first written to a temporary file in the target's directory. Its name starts with
//! `.eonseal-tmp-`, followed by 16 hex digits from the OS RNG; it is created exclusively and, on Unix, with
//! mode 0600. Only when the caller has written everything without error is the file synced
//! (`File::sync_all`) and moved to the target name with `std::fs::rename`. On Unix the parent directory is synced
//! after the rename; Windows cannot sync a directory, so that step is skipped there. On any error, or if the
//! temporary file is dropped without being persisted, it is deleted.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use rand_core::Rng;

use crate::error::{Error, KeyFileError};
use crate::rng;

/// The name prefix of every temporary file (INTENT.md K7).
pub const TEMP_PREFIX: &str = ".eonseal-tmp-";

/// What to do when the target file already exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Overwrite {
    /// Refuse with an `AlreadyExists` I/O error. The CLI default (INTENT.md K7).
    Refuse,
    /// Replace the target atomically (`--force`, `passwd`, `rekey`).
    Replace,
}

/// A temporary file beside its target. Deleted on drop unless [`TempFile::persist`] succeeded.
pub(crate) struct TempFile {
    path: PathBuf,
    file: Option<File>,
}

impl TempFile {
    /// Creates a new, empty temporary file in the directory of `target`.
    pub(crate) fn new_beside(target: &Path) -> io::Result<Self> {
        let dir = parent_dir(target);
        for _ in 0..16 {
            let mut random = [0u8; 8];
            rng::os().fill_bytes(&mut random);
            let mut name = String::from(TEMP_PREFIX);
            for byte in random {
                name.push_str(&format!("{byte:02x}"));
            }
            let path = dir.join(name);
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(&path) {
                Ok(file) => {
                    return Ok(Self {
                        path,
                        file: Some(file),
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not create a unique temporary file",
        ))
    }

    /// The open temporary file.
    pub(crate) fn file(&mut self) -> io::Result<&mut File> {
        self.file
            .as_mut()
            .ok_or_else(|| io::Error::other("temporary file already closed"))
    }

    /// Syncs the temporary file and moves it to `target`.
    pub(crate) fn persist(mut self, target: &Path, overwrite: Overwrite) -> io::Result<()> {
        let file = self
            .file
            .take()
            .ok_or_else(|| io::Error::other("temporary file already closed"))?;
        file.sync_all()?;
        // Windows cannot rename a file that is still open.
        drop(file);
        if overwrite == Overwrite::Refuse && exists(target) {
            return Err(already_exists());
        }
        // There is a short window between this check and the rename in which another process could create the
        // target. The refusal protects against mistakes, not against an adversary with write access to the
        // directory.
        fs::rename(&self.path, target)?;
        // Disarm the drop-time deletion: the temporary path no longer exists.
        self.path = PathBuf::new();
        sync_dir(&parent_dir(target))?;
        Ok(())
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        drop(self.file.take());
        if !self.path.as_os_str().is_empty() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Writes `target` atomically: `write` fills a temporary file, which replaces or creates the target only if
/// `write` returned `Ok`.
pub(crate) fn write_atomic<F>(target: &Path, overwrite: Overwrite, write: F) -> Result<(), Error>
where
    F: FnOnce(&mut File) -> Result<(), Error>,
{
    if overwrite == Overwrite::Refuse && exists(target) {
        return Err(already_exists().into());
    }
    let mut tmp = TempFile::new_beside(target)?;
    write(tmp.file()?)?;
    tmp.persist(target, overwrite)?;
    Ok(())
}

/// Creates `dir` and its missing parents; on Unix new directories get mode 0700 (INTENT.md K5).
pub(crate) fn create_private_dir_all(dir: &Path) -> io::Result<()> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

/// Refuses a key file that others than its owner can access (Unix: any group or other permission bit set).
///
/// On Windows there are no Unix modes; the MVP does not check ACLs (INTENT.md K5, A7).
pub(crate) fn check_private_file(path: &Path) -> Result<(), Error> {
    let meta = fs::metadata(path)?;
    if !meta.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file").into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(KeyFileError::Permissions.into());
        }
    }
    #[cfg(not(unix))]
    let _ = KeyFileError::Permissions;
    Ok(())
}

fn parent_dir(target: &Path) -> PathBuf {
    match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

fn exists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn already_exists() -> io::Error {
    io::Error::new(
        io::ErrorKind::AlreadyExists,
        "the output file already exists",
    )
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> io::Result<()> {
    // Windows cannot sync a directory. Atomicity still holds; only durability after a power loss is weaker
    // (INTENT.md K7, documented in SECURITY.md).
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn scratch_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("eonseal-fsutil-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn leftovers(dir: &Path) -> Vec<String> {
        fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(TEMP_PREFIX))
            .collect()
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "file permissions and syncing are not fully emulated by Miri"
    )]
    fn k7_temp_file_prefix_and_mode() {
        let dir = scratch_dir("prefix");
        let target = dir.join("out.bin");
        let mut tmp = TempFile::new_beside(&target).unwrap();
        let name = tmp.path.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.starts_with(".eonseal-tmp-"), "{name}");
        assert_eq!(name.len(), TEMP_PREFIX.len() + 16);
        assert_eq!(tmp.path.parent().unwrap(), dir.as_path());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&tmp.path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        tmp.file().unwrap().write_all(b"data").unwrap();
        tmp.persist(&target, Overwrite::Refuse).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"data");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert!(leftovers(&dir).is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "file permissions and syncing are not fully emulated by Miri"
    )]
    fn k7_failed_write_leaves_no_output() {
        let dir = scratch_dir("fail");
        let target = dir.join("out.bin");
        let err = write_atomic(&target, Overwrite::Refuse, |f| {
            f.write_all(b"partial")?;
            Err(Error::corrupted("simulated failure"))
        })
        .unwrap_err();
        assert!(matches!(err, Error::Corrupted(_)));
        assert!(!target.exists());
        assert!(leftovers(&dir).is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "file permissions and syncing are not fully emulated by Miri"
    )]
    fn k7_existing_output_requires_force() {
        let dir = scratch_dir("force");
        let target = dir.join("out.bin");
        fs::write(&target, b"old").unwrap();
        let err =
            write_atomic(&target, Overwrite::Refuse, |f| Ok(f.write_all(b"new")?)).unwrap_err();
        assert!(matches!(err, Error::Io(ref e) if e.kind() == io::ErrorKind::AlreadyExists));
        assert_eq!(fs::read(&target).unwrap(), b"old");
        write_atomic(&target, Overwrite::Replace, |f| Ok(f.write_all(b"new")?)).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new");
        assert!(leftovers(&dir).is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    #[cfg_attr(
        miri,
        ignore = "file permissions and syncing are not fully emulated by Miri"
    )]
    fn k5_unix_mode_0644_rejected() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch_dir("mode");
        let path = dir.join("id.eonseal");
        fs::write(&path, b"x").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            check_private_file(&path),
            Err(Error::KeyFile(KeyFileError::Permissions))
        ));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        check_private_file(&path).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }
}
