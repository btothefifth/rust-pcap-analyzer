//! Local no-clobber publication: one file with [`write_new`], or several files as a
//! set with [`Staged`]. No networking or automatic repository mutation.
use crate::{Error, ErrorCode, Result};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
static SERIAL: AtomicU64 = AtomicU64::new(0);

pub fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = File::open(path)?;
    let cap = limit
        .checked_add(1)
        .ok_or_else(|| Error::limit("input_bytes"))?;
    let mut data = Vec::new();
    file.take(cap as u64).read_to_end(&mut data)?;
    if data.len() > limit {
        return Err(Error::limit("input_bytes"));
    }
    Ok(data)
}
#[derive(Debug)]
pub struct Publication {
    pub file_synced: bool,
    pub directory_synced: bool,
}
struct Temporary(PathBuf, bool);
impl Drop for Temporary {
    fn drop(&mut self) {
        if self.1 {
            let _ = fs::remove_file(&self.0);
        }
    }
}

/// Requires a trusted, stable parent directory on a filesystem supporting hard
/// links. A competing existing destination wins; it is never overwritten.
/// A failure after the link commit explicitly says the output was committed.
pub fn write_new(path: &Path, bytes: &[u8]) -> Result<Publication> {
    write_new_with(path, u64::MAX, |file| Ok(file.write_all(bytes)?))
}

/// [`write_new`] with the content produced by `write`, which may write at most
/// `maximum` bytes: a write past it fails with an I/O error and nothing is
/// published. The temporary file is removed on any failure before the commit.
pub fn write_new_with(
    path: &Path,
    maximum: u64,
    write: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<Publication> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent = parent.canonicalize()?;
    let name = path
        .file_name()
        .ok_or_else(|| Error::new(ErrorCode::Usage, 0, "output", "output must name a file"))?;
    let destination = parent.join(name);
    match fs::symlink_metadata(&destination) {
        Ok(_) => {
            return Err(Error::new(
                ErrorCode::OutputExists,
                0,
                "output",
                "refusing to replace an existing file or link",
            ))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let mut opened = None;
    for _ in 0..16 {
        let serial = SERIAL.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(
            ".pcap-evidence-{}-{serial}.partial",
            std::process::id()
        ));
        match create_new_io(&candidate) {
            Ok(file) => {
                opened = Some((Temporary(candidate, true), file));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    let (mut temporary, file) = opened.ok_or_else(|| {
        Error::new(
            ErrorCode::Io,
            0,
            "output",
            "temporary-name budget exhausted",
        )
    })?;
    let mut budgeted = ByteBudget {
        inner: std::io::BufWriter::new(file),
        remaining: maximum,
    };
    write(&mut budgeted)?;
    budgeted.flush()?;
    let file = budgeted.inner.into_inner().map_err(|e| e.into_error())?;
    file.sync_all()?;
    drop(file);
    // Hard-link creation is the atomic commit/no-replace operation. No unsafe
    // rename fallback on filesystems where that guarantee is unavailable.
    if let Err(e) = fs::hard_link(&temporary.0, &destination) {
        return Err(if e.kind() == std::io::ErrorKind::AlreadyExists {
            Error::new(
                ErrorCode::OutputExists,
                0,
                "output",
                "another writer already published the destination",
            )
        } else {
            Error::io(e)
        });
    }
    fs::remove_file(&temporary.0).map_err(|e| committed("temporary cleanup failed", &e))?;
    temporary.1 = false;
    let directory_synced = sync_directory_io(&parent)
        .map_err(|e| committed("directory durability unconfirmed", &e))?;
    Ok(Publication {
        file_synced: true,
        directory_synced,
    })
}

/// A writer that refuses, with an I/O error, any write that would take the
/// output past `remaining` bytes.
pub struct ByteBudget<W: Write> {
    pub inner: W,
    pub remaining: u64,
}

impl<W: Write> Write for ByteBudget<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() as u64 > self.remaining {
            return Err(std::io::Error::other("output byte budget exceeded"));
        }
        let written = self.inner.write(bytes)?;
        self.remaining -= written as u64;
        Ok(written)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Flush a directory's entries to stable storage. Returns `false` where the
/// platform cannot open a directory for that (anything but Unix); the entries
/// are then as durable as the filesystem makes them on its own.
pub fn sync_directory(path: &Path) -> Result<bool> {
    Ok(sync_directory_io(path)?)
}

fn sync_directory_io(path: &Path) -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        File::open(path)?.sync_all()?;
        Ok(true)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(false)
    }
}

/// Create a file that must not exist yet, readable and writable by the owner only.
pub fn create_new(path: &Path) -> Result<File> {
    Ok(create_new_io(path)?)
}

fn create_new_io(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn committed(what: &str, error: &std::io::Error) -> Error {
    Error::new(
        ErrorCode::Io,
        0,
        "output_committed",
        format!("output committed; {what}: {error}"),
    )
}

/// Several files published into one existing directory as a set.
///
/// Every file is first written to `<name>.partial`. [`Staged::publish`] flushes
/// each partial, hard-links it to its final name in the order the files were
/// staged, and flushes the directory. A link never replaces an existing name.
///
/// Hard links cannot publish several names atomically, so **the last file
/// staged is the commit marker**: a reader treats the set as complete only when
/// that name exists. If a link fails before the marker is published, the names
/// this call already linked are withdrawn and nothing is published. Dropping a
/// `Staged` that was not published removes its partial files unless
/// [`Staged::keep_partials`] was set.
///
/// Like [`write_new`], this requires a trusted, stable directory on a
/// filesystem that supports hard links.
pub struct Staged {
    directory: PathBuf,
    names: Vec<String>,
    keep_partials: bool,
    owns_partials: bool,
}

impl Staged {
    /// Stage files for `directory`, which must already exist.
    pub fn new(directory: &Path) -> Result<Self> {
        let directory = directory.canonicalize()?;
        if !directory.is_dir() {
            return Err(Error::new(
                ErrorCode::Usage,
                0,
                "output",
                "staged publication needs a directory",
            ));
        }
        Ok(Self {
            directory,
            names: Vec::new(),
            keep_partials: false,
            owns_partials: true,
        })
    }

    /// Never remove a `<name>.partial` file. After publication both names refer
    /// to the same file; a set that is never published leaves its partial files
    /// behind for inspection.
    pub fn keep_partials(mut self) -> Self {
        self.keep_partials = true;
        self
    }

    fn partial(&self, name: &str) -> PathBuf {
        self.directory.join(format!("{name}.partial"))
    }

    /// Stage `name` for a writer that creates the file itself, and return the
    /// path it must create. Refuses a partial file that already exists, so every
    /// partial this publication later links or removes is one its caller made.
    pub fn reserve(&mut self, name: &str) -> Result<PathBuf> {
        let mut components = Path::new(name).components();
        let plain = matches!(
            (components.next(), components.next()),
            (Some(std::path::Component::Normal(only)), None) if only == name
        );
        if !plain || self.names.iter().any(|staged| staged == name) {
            return Err(Error::new(
                ErrorCode::Usage,
                0,
                "output",
                "staged name must be one distinct file name",
            ));
        }
        let partial = self.partial(name);
        match fs::symlink_metadata(&partial) {
            Ok(_) => {
                return Err(Error::new(
                    ErrorCode::OutputExists,
                    0,
                    "output",
                    "refusing to reuse an existing partial file",
                ))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        self.names.push(name.to_owned());
        Ok(partial)
    }

    /// Stage `name` and return its open partial file for the caller to write.
    pub fn create(&mut self, name: &str) -> Result<File> {
        let partial = self.reserve(name)?;
        create_new(&partial).inspect_err(|_| {
            // Not created by this call, so not this publication's to remove.
            self.names.pop();
        })
    }

    /// Stage `name` with the given contents.
    pub fn write(&mut self, name: &str, bytes: &[u8]) -> Result<()> {
        self.create(name)?.write_all(bytes)?;
        Ok(())
    }

    /// Publish every staged file. An error whose field is `output_committed`
    /// means the whole set is published and only cleanup or the directory flush
    /// failed; any other error means no staged name was published.
    pub fn publish(mut self) -> Result<Publication> {
        if self.names.is_empty() {
            return Err(Error::new(
                ErrorCode::Usage,
                0,
                "output",
                "nothing staged for publication",
            ));
        }
        for name in &self.names {
            OpenOptions::new()
                .write(true)
                .open(self.partial(name))?
                .sync_all()?;
        }
        for (index, name) in self.names.iter().enumerate() {
            let Err(error) = fs::hard_link(self.partial(name), self.directory.join(name)) else {
                continue;
            };
            let stranded = self.names[..index]
                .iter()
                .rev()
                .filter(|done| fs::remove_file(self.directory.join(done)).is_err())
                .count();
            return Err(if stranded != 0 {
                Error::new(
                    ErrorCode::Io,
                    0,
                    "output_incomplete",
                    format!(
                        "publication failed ({error}) and {stranded} earlier file(s) \
                         could not be withdrawn; the commit marker was not published"
                    ),
                )
            } else if error.kind() == std::io::ErrorKind::AlreadyExists {
                Error::new(
                    ErrorCode::OutputExists,
                    0,
                    "output",
                    "refusing to replace an existing file or link",
                )
            } else {
                Error::io(error)
            });
        }
        self.owns_partials = false;
        if !self.keep_partials {
            for name in &self.names {
                fs::remove_file(self.partial(name))
                    .map_err(|e| committed("temporary cleanup failed", &e))?;
            }
        }
        let directory_synced = sync_directory_io(&self.directory)
            .map_err(|e| committed("directory durability unconfirmed", &e))?;
        Ok(Publication {
            file_synced: true,
            directory_synced,
        })
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        if self.owns_partials && !self.keep_partials {
            for name in &self.names {
                let _ = fs::remove_file(self.partial(name));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scratch directory owned by one test and removed when it ends.
    struct Scratch(PathBuf);
    impl Scratch {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "pcap-evidence-core-publish-{label}-{}-{}",
                std::process::id(),
                SERIAL.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn names(&self) -> Vec<String> {
            let mut names: Vec<String> = fs::read_dir(&self.0)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_streamed_write_past_its_budget_publishes_nothing_and_leaves_nothing() {
        let scratch = Scratch::new("streamed");
        let path = scratch.0.join("out.json");
        let error = write_new_with(&path, 3, |w| Ok(w.write_all(b"four")?)).unwrap_err();
        assert_eq!(error.code, ErrorCode::Io);
        let failed = write_new_with(&path, 10, |w| {
            w.write_all(b"ab")?;
            Err(Error::limit("producer"))
        })
        .unwrap_err();
        assert_eq!(failed.field, "producer");
        assert!(scratch.names().is_empty());
        write_new_with(&path, 4, |w| Ok(w.write_all(b"four")?)).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"four");
        assert_eq!(scratch.names(), ["out.json"]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let exists = write_new_with(&path, 4, |_| Ok(())).unwrap_err();
        assert_eq!(exists.code, ErrorCode::OutputExists);
        assert_eq!(exists.field, "output");
    }

    #[test]
    fn staged_files_are_published_together_and_partials_are_removed() {
        let scratch = Scratch::new("set");
        let mut staged = Staged::new(&scratch.0).unwrap();
        staged.write("store.bin", b"store").unwrap();
        staged
            .create("receipt.json")
            .unwrap()
            .write_all(b"{}")
            .unwrap();
        assert_eq!(
            scratch.names(),
            ["receipt.json.partial", "store.bin.partial"]
        );
        let publication = staged.publish().unwrap();
        assert!(publication.file_synced);
        assert_eq!(publication.directory_synced, cfg!(unix));
        assert_eq!(scratch.names(), ["receipt.json", "store.bin"]);
        assert_eq!(fs::read(scratch.0.join("store.bin")).unwrap(), b"store");
        assert_eq!(fs::read(scratch.0.join("receipt.json")).unwrap(), b"{}");
    }

    #[test]
    fn an_existing_destination_wins_and_earlier_links_are_withdrawn() {
        let scratch = Scratch::new("conflict");
        fs::write(scratch.0.join("receipt.json"), b"theirs").unwrap();
        let mut staged = Staged::new(&scratch.0).unwrap();
        staged.write("store.bin", b"ours").unwrap();
        staged.write("receipt.json", b"ours").unwrap();
        let error = staged.publish().unwrap_err();
        assert_eq!(
            (error.code, error.field),
            (ErrorCode::OutputExists, "output")
        );
        // The competing file is untouched, the first link is gone, and the
        // partial files were removed when the publication was dropped.
        assert_eq!(scratch.names(), ["receipt.json"]);
        assert_eq!(fs::read(scratch.0.join("receipt.json")).unwrap(), b"theirs");
    }

    #[test]
    fn dropping_an_unpublished_set_removes_only_its_partials() {
        let scratch = Scratch::new("drop");
        fs::write(scratch.0.join("other.partial"), b"theirs").unwrap();
        let mut staged = Staged::new(&scratch.0).unwrap();
        staged.write("store.bin", b"ours").unwrap();
        let error = staged.create("other").unwrap_err();
        assert_eq!(error.code, ErrorCode::OutputExists);
        drop(staged);
        assert_eq!(scratch.names(), ["other.partial"]);
        assert_eq!(
            fs::read(scratch.0.join("other.partial")).unwrap(),
            b"theirs"
        );
    }

    #[test]
    fn kept_partials_share_storage_with_the_published_names() {
        let scratch = Scratch::new("keep");
        let mut staged = Staged::new(&scratch.0).unwrap().keep_partials();
        staged.write("store.bin", b"store").unwrap();
        staged.publish().unwrap();
        assert_eq!(scratch.names(), ["store.bin", "store.bin.partial"]);
        assert_eq!(
            fs::read(scratch.0.join("store.bin.partial")).unwrap(),
            b"store"
        );
    }

    #[test]
    fn kept_partials_survive_a_set_that_was_never_published() {
        let scratch = Scratch::new("keep-unpublished");
        let mut staged = Staged::new(&scratch.0).unwrap().keep_partials();
        staged.write("evidence.ndjson", b"first rows").unwrap();
        drop(staged);
        assert_eq!(scratch.names(), ["evidence.ndjson.partial"]);
        assert_eq!(
            fs::read(scratch.0.join("evidence.ndjson.partial")).unwrap(),
            b"first rows"
        );
    }

    #[test]
    fn a_reserved_name_is_published_once_its_writer_created_the_file() {
        let scratch = Scratch::new("reserve");
        let mut staged = Staged::new(&scratch.0).unwrap();
        let partial = staged.reserve("store.bin").unwrap();
        assert_eq!(partial.file_name().unwrap(), "store.bin.partial");
        create_new(&partial).unwrap().write_all(b"store").unwrap();
        staged.publish().unwrap();
        assert_eq!(scratch.names(), ["store.bin"]);

        // A reserved file that was never written cannot be published.
        let mut staged = Staged::new(&scratch.0).unwrap();
        staged.reserve("missing.bin").unwrap();
        assert_eq!(staged.publish().unwrap_err().code, ErrorCode::Io);
        assert_eq!(scratch.names(), ["store.bin"]);
    }

    #[test]
    fn names_must_be_single_distinct_components_and_a_set_cannot_be_empty() {
        let scratch = Scratch::new("names");
        let mut staged = Staged::new(&scratch.0).unwrap();
        for name in ["", ".", "..", "a/b", "/a", "a/"] {
            let error = staged.write(name, b"x").unwrap_err();
            assert_eq!(error.code, ErrorCode::Usage, "{name:?}");
        }
        staged.write("a", b"x").unwrap();
        assert_eq!(staged.write("a", b"x").unwrap_err().code, ErrorCode::Usage);
        drop(staged);
        assert!(scratch.names().is_empty());

        let empty = Staged::new(&scratch.0).unwrap();
        assert_eq!(empty.publish().unwrap_err().code, ErrorCode::Usage);
        let file = scratch.0.join("file");
        fs::write(&file, b"x").unwrap();
        assert_eq!(
            Staged::new(&file).err().map(|e| e.code),
            Some(ErrorCode::Usage)
        );
        assert_eq!(
            Staged::new(&scratch.0.join("absent")).err().map(|e| e.code),
            Some(ErrorCode::Io)
        );
    }

    #[test]
    fn create_new_never_opens_an_existing_file() {
        let scratch = Scratch::new("create");
        let path = scratch.0.join("new");
        create_new(&path).unwrap().write_all(b"first").unwrap();
        assert_eq!(create_new(&path).unwrap_err().code, ErrorCode::Io);
        assert_eq!(fs::read(&path).unwrap(), b"first");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0);
        }
    }

    #[test]
    fn sync_directory_reports_whether_the_platform_synced() {
        let scratch = Scratch::new("sync");
        assert_eq!(sync_directory(&scratch.0).unwrap(), cfg!(unix));
        #[cfg(unix)]
        assert_eq!(
            sync_directory(&scratch.0.join("absent")).unwrap_err().code,
            ErrorCode::Io
        );
    }

    #[test]
    fn write_new_publishes_once_and_leaves_no_temporary() {
        let scratch = Scratch::new("single");
        let path = scratch.0.join("report.json");
        let publication = write_new(&path, b"{}").unwrap();
        assert!(publication.file_synced);
        assert_eq!(publication.directory_synced, cfg!(unix));
        let error = write_new(&path, b"again").unwrap_err();
        assert_eq!(error.code, ErrorCode::OutputExists);
        assert_eq!(scratch.names(), ["report.json"]);
        assert_eq!(fs::read(&path).unwrap(), b"{}");
    }
}
