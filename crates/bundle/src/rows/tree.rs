//! Read the documents of a result, which are trees here and files for everybody else.
use crate::bad;
use pcap_evidence_core::{json::Json as J, Result};

pub(super) trait Tree {
    fn get(&self, key: &str) -> Option<&J>;
    fn at(&self, key: &str) -> Result<&J>;
    fn list(&self) -> Result<&[J]>;
    fn text(&self) -> Result<&str>;
    /// A number, or a wide one, which is a string in a document.
    fn int(&self) -> Result<i64>;
    fn known(&self) -> Option<&J>;
}

impl Tree for J {
    fn get(&self, key: &str) -> Option<&J> {
        match self {
            J::Object(fields) => fields.iter().find(|(k, _)| *k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn at(&self, key: &str) -> Result<&J> {
        self.get(key).ok_or_else(|| bad("rows_member"))
    }
    fn list(&self) -> Result<&[J]> {
        match self {
            J::Array(items) => Ok(items),
            _ => Err(bad("rows_list")),
        }
    }
    fn text(&self) -> Result<&str> {
        match self {
            J::String(text) => Ok(text),
            _ => Err(bad("rows_text")),
        }
    }
    fn int(&self) -> Result<i64> {
        match self {
            J::Number(n) => i64::try_from(*n).ok(),
            J::String(text) => text.parse().ok(),
            _ => None,
        }
        .ok_or_else(|| bad("rows_number"))
    }
    fn known(&self) -> Option<&J> {
        (*self != J::Null).then_some(self)
    }
}

/// The place of a packet: the number of its file, and its own in there.
pub(super) type Origin = (i64, i64);

pub(super) fn origin(packet: &J) -> Result<Origin> {
    Ok((packet.at("member")?.int()?, packet.at("frame")?.int()?))
}
