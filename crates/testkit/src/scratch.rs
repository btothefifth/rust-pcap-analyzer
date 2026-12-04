//! Unique temporary directories that are removed when dropped.

use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

/// A directory that exists for the lifetime of the value and is deleted, with everything
/// in it, on drop. Every call creates a new directory, so tests may run in parallel.
///
/// The value dereferences to its [`Path`]: `scratch.join("out.json")` works directly.
#[derive(Debug)]
pub struct Scratch {
    path: PathBuf,
}

impl Scratch {
    /// Creates a directory under the system temporary directory.
    #[track_caller]
    pub fn new(label: &str) -> Self {
        Self::under(std::env::temp_dir(), label)
    }

    /// Creates a directory under `parent`, creating `parent` first if needed. Integration
    /// tests normally reach this through [`scratch!`](crate::scratch!), which passes Cargo's
    /// per-target temporary directory.
    #[track_caller]
    pub fn under(parent: impl AsRef<Path>, label: &str) -> Self {
        let plain = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_';
        assert!(
            !label.is_empty() && label.bytes().all(plain),
            "scratch label {label:?} must be a plain name (letters, digits, '-' or '_')"
        );
        let parent = parent.as_ref();
        std::fs::create_dir_all(parent)
            .unwrap_or_else(|error| panic!("create scratch parent {}: {error}", parent.display()));
        loop {
            let serial = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(format!("{label}-{}-{serial}", std::process::id()));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self { path },
                // A directory left behind by an earlier process that had the same id.
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("create scratch directory {}: {error}", path.display()),
            }
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Writes `bytes` to the file `name` in this directory and returns its path.
    #[track_caller]
    pub fn write(&self, name: &str, bytes: impl AsRef<[u8]>) -> PathBuf {
        let path = self.path.join(name);
        std::fs::write(&path, bytes)
            .unwrap_or_else(|error| panic!("write {}: {error}", path.display()));
        path
    }
}

impl Deref for Scratch {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.path
    }
}

impl AsRef<Path> for Scratch {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Creates a [`Scratch`] directory under Cargo's `CARGO_TARGET_TMPDIR`, so leftovers from a
/// killed test stay inside `target/`. Usable only where Cargo sets that variable at compile
/// time (integration tests and benches); elsewhere use [`Scratch::new`].
#[macro_export]
macro_rules! scratch {
    ($label:expr) => {
        $crate::scratch::Scratch::under(env!("CARGO_TARGET_TMPDIR"), $label)
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directories_are_unique_and_removed_on_drop() {
        let first = Scratch::new("testkit-scratch");
        let second = Scratch::new("testkit-scratch");
        assert_ne!(first.path(), second.path());
        assert!(first.is_dir() && second.is_dir());
        let file = first.write("nested.bin", [1u8, 2, 3]);
        assert_eq!(std::fs::read(&file).unwrap(), [1, 2, 3]);
        assert_eq!(file, first.join("nested.bin"));
        std::fs::create_dir(first.join("inner")).unwrap();
        std::fs::write(first.join("inner").join("deep"), b"x").unwrap();
        let kept = first.path().to_path_buf();
        drop(first);
        assert!(!kept.exists());
        assert!(second.is_dir());
    }

    #[test]
    fn parallel_callers_never_share_a_directory() {
        let parent = Scratch::new("testkit-scratch-parent");
        let paths: Vec<PathBuf> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        (0..16)
                            .map(|_| {
                                let scratch = Scratch::under(parent.join("missing/parent"), "t");
                                scratch.write("probe", b"");
                                scratch.path().to_path_buf()
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|handle| handle.join().unwrap())
                .collect()
        });
        let unique: std::collections::BTreeSet<_> = paths.iter().collect();
        assert_eq!(unique.len(), 128);
        assert!(paths.iter().all(|path| !path.exists()));
    }

    #[test]
    fn an_existing_directory_is_skipped_not_reused() {
        let parent = Scratch::new("testkit-scratch-stale");
        let next = NEXT.load(Ordering::Relaxed);
        // Other tests take serials concurrently, so occupy a run of them.
        for serial in next..next + 512 {
            let stale = parent.join(format!("s-{}-{serial}", std::process::id()));
            std::fs::create_dir(&stale).unwrap();
            std::fs::write(stale.join("keep"), b"stale").unwrap();
        }
        let fresh = Scratch::under(parent.path(), "s");
        assert_eq!(std::fs::read_dir(fresh.path()).unwrap().count(), 0);
        drop(fresh);
        assert_eq!(std::fs::read_dir(parent.path()).unwrap().count(), 512);
    }

    #[test]
    #[should_panic(expected = "must be a plain name")]
    fn labels_cannot_escape_the_parent() {
        let _ = Scratch::new("../escape");
    }
}
