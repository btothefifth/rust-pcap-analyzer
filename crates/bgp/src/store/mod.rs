//! Sealed source stores: the captured-session journal (PCBGP001), raw MRT
//! (PCBMRT01) and BMP (PCBBMP01) blobs, and the PCBMRT02 raw-record stream.
//! [`open()`] opens the first three, whichever a file turns out to be.
pub mod bmp_blob;
pub mod captured;
pub mod mrt_blob;
pub mod mrt_stream;
pub mod mrt_stream_visit;
pub mod open;
pub(crate) mod rib_support;
pub(crate) mod source_file;

pub use open::{open, ReplayLimits, Replayed, SourceReplay, StoreKind};
