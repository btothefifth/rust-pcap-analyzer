//! The history store's dialect of the shared little-endian codec.
use crate::{bad, Error};
use pcap_evidence_core::codec;

/// Error fields of history records. Offsets are not reported.
pub struct History;
impl codec::Dialect for History {
    const BLOB: &'static str = "history_blob";
    const OFFSET: &'static str = "history_offset";
    const RECORD: &'static str = "history_record";
    const BOOLEAN: &'static str = "history_bool";
    const TEXT: &'static str = "history_text";
    fn malformed(field: &'static str, _offset: usize, detail: &'static str) -> Error {
        bad(field, detail)
    }
}
pub type Encoder = codec::Encoder<History>;
pub type Decoder<'a> = codec::Decoder<'a, History>;
