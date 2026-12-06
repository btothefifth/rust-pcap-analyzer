//! Bounded, byte-compatible projections without an archive-sized JSON tree.
use super::MrtReplayArchive;
use crate::import::event::Bgp4mpEvent;
use crate::render::claims::Claims;
use crate::render::store::rib::project_rib;
use pcap_evidence_core::depth::bad;
use pcap_evidence_core::json::Json;
use pcap_evidence_core::{Error, ErrorCode, Result};
use std::io::Write;

/// Include the original source event without selecting a winner or rewriting
/// its label when the queried real session belongs to its affected inventory.
pub(crate) fn event_affects_session(event: &Bgp4mpEvent, session: &str) -> bool {
    if event.session.as_deref() == Some(session) {
        return true;
    }
    if !event.status.names_affected_scopes() {
        return false;
    }
    event
        .affected_scopes
        .as_ref()
        .is_some_and(|scopes| scopes.iter().any(|scope| scope.session == session))
}

pub(crate) struct Projection<'a> {
    writer: Option<&'a mut dyn Write>,
    used: usize,
    limit: usize,
}

impl<'a> Projection<'a> {
    pub(crate) fn new(writer: Option<&'a mut dyn Write>, limit: usize) -> Self {
        Self {
            writer,
            used: 0,
            limit,
        }
    }

    pub(crate) fn used(&self) -> usize {
        self.used
    }
    fn account(&mut self, length: usize) -> Result<()> {
        self.used = self
            .used
            .checked_add(length)
            .filter(|size| *size <= self.limit)
            .ok_or_else(|| Error::limit("report_bytes"))?;
        Ok(())
    }

    // Only punctuation and the already-validated, cached state encoding use
    // this private method. All labels/capture-derived strings use Json escaping.
    pub(crate) fn raw(&mut self, value: &str) -> Result<()> {
        self.account(value.len())?;
        if let Some(writer) = &mut self.writer {
            writer.write_all(value.as_bytes())?;
        }
        Ok(())
    }

    pub(crate) fn value(&mut self, value: Json) -> Result<()> {
        self.value_ref(&value)
    }

    pub(crate) fn value_ref(&mut self, value: &Json) -> Result<()> {
        value.encoded_len_bounded(self.limit.saturating_sub(self.used))?;
        self.borrowed_value(value)
    }

    // Walk admitted JSON by reference, without a second tree or encoded buffer.
    fn borrowed_value(&mut self, value: &Json) -> Result<()> {
        match value {
            Json::Null => self.raw("null"),
            Json::Bool(value) => self.raw(if *value { "true" } else { "false" }),
            Json::Number(value) => self.raw(&value.to_string()),
            Json::String(value) => self.text(value),
            Json::Array(values) => {
                self.raw("[")?;
                for (index, value) in values.iter().enumerate() {
                    if index != 0 {
                        self.raw(",")?;
                    }
                    self.borrowed_value(value)?;
                }
                self.raw("]")
            }
            Json::Object(values) => {
                self.raw("{")?;
                for (index, (key, value)) in values.iter().enumerate() {
                    self.field(key, index == 0)?;
                    self.borrowed_value(value)?;
                }
                self.raw("}")
            }
        }
    }

    pub(crate) fn text(&mut self, value: &str) -> Result<()> {
        let size = value
            .chars()
            .try_fold(2usize, |size, c| {
                size.checked_add(match c {
                    '"' | '\\' | '\n' | '\r' | '\t' | '\x08' | '\x0c' => 2,
                    c if (c as u32) < 32 => 6,
                    c => c.len_utf8(),
                })
            })
            .filter(|size| *size <= self.limit.saturating_sub(self.used))
            .ok_or_else(|| Error::limit("report_bytes"))?;
        if self.writer.is_none() {
            return self.account(size);
        }
        self.raw("\"")?;
        let mut start = 0;
        for (index, c) in value.char_indices() {
            if c != '"' && c != '\\' && (c as u32) >= 32 {
                continue;
            }
            self.raw(&value[start..index])?;
            match c {
                '"' => self.raw("\\\"")?,
                '\\' => self.raw("\\\\")?,
                '\n' => self.raw("\\n")?,
                '\r' => self.raw("\\r")?,
                '\t' => self.raw("\\t")?,
                '\x08' => self.raw("\\b")?,
                '\x0c' => self.raw("\\f")?,
                c if (c as u32) < 32 => self.raw(&format!("\\u{:04x}", c as u32))?,
                _ => unreachable!("only escape characters enter this branch"),
            }
            start = index + c.len_utf8();
        }
        self.raw(&value[start..])?;
        self.raw("\"")
    }

    pub(crate) fn field(&mut self, key: &'static str, first: bool) -> Result<()> {
        if !first {
            self.raw(",")?;
        }
        self.text(key)?;
        self.raw(":")
    }

    /// A claims table's members, none of them the object's first.
    pub(crate) fn claims(&mut self, claims: &Claims) -> Result<()> {
        for (key, value) in claims.members() {
            self.field(key, false)?;
            self.value(value)?;
        }
        Ok(())
    }
}

impl MrtReplayArchive {
    /// Exact typed RIB preflight followed by borrowed streaming. A size failure
    /// writes no bytes and never constructs an aggregate RIB JSON tree.
    pub fn write_bgp4mp_rib_bounded_line(
        &self,
        session: Option<&str>,
        writer: &mut dyn Write,
        limit: usize,
    ) -> Result<usize> {
        let mut measure = Projection {
            writer: None,
            used: 0,
            limit,
        };
        project_rib(&self.bgp4mp_rib, session, &mut measure)?;
        measure.raw("\n")?;
        let expected = measure.used;
        let mut out = Projection {
            writer: Some(writer),
            used: 0,
            limit: expected,
        };
        project_rib(&self.bgp4mp_rib, session, &mut out)?;
        out.raw("\n")?;
        if out.used != expected {
            return Err(bad("bgp_mrt_output", 0, "RIB projection size changed"));
        }
        Ok(out.used)
    }

    fn project_session(&self, session: &str, out: &mut Projection<'_>) -> Result<()> {
        if !self
            .candidates
            .iter()
            .any(|candidate| candidate.session == session)
            && !self
                .bgp4mp_candidates
                .iter()
                .any(|candidate| candidate.session == session)
            && !self
                .bgp4mp_events
                .iter()
                .any(|event| event_affects_session(event, session))
        {
            return Err(Error::new(
                ErrorCode::InvalidIndex,
                0,
                "bgp_session",
                "session is not present in the sealed MRT store",
            ));
        }
        self.project_imported_session_query(session, out)
    }

    /// Exact current v4 JSON size. No whole-archive Json/String is constructed;
    /// each projected value is temporary, but session queries also retain a
    /// fallibly grown observation-index set for deduplication.
    pub fn encoded_len_bounded(&self, limit: usize) -> Result<usize> {
        let mut out = Projection {
            writer: None,
            used: 0,
            limit,
        };
        self.project(&mut out)?;
        Ok(out.used)
    }

    /// Preserve the current v4 JSON bytes for callers that need a String.
    /// Prefer `write_bounded_line` for files to avoid an aggregate output buffer.
    pub fn encode_bounded(&self, limit: usize) -> Result<String> {
        let size = self.encoded_len_bounded(limit)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(size)
            .map_err(|_| Error::limit("bgp_mrt_output_allocation"))?;
        let mut out = Projection {
            writer: Some(&mut bytes),
            used: 0,
            limit: size,
        };
        self.project(&mut out)?;
        if out.used != size {
            return Err(bad("bgp_mrt_output", 0, "projection size changed"));
        }
        String::from_utf8(bytes)
            .map_err(|_| bad("bgp_mrt_output", 0, "JSON projection is not UTF-8"))
    }

    /// Validate the entire output budget, including newline, before writing.
    /// I/O failures can leave partial bytes; the caller still owns staging,
    /// syncing, exclusive publication, and receipt-last commit semantics.
    pub fn write_bounded_line(&self, writer: &mut dyn Write, limit: usize) -> Result<usize> {
        let body_limit = limit
            .checked_sub(1)
            .ok_or_else(|| Error::limit("report_bytes"))?;
        let body = self.encoded_len_bounded(body_limit)?;
        let expected = body
            .checked_add(1)
            .ok_or_else(|| Error::limit("report_bytes"))?;
        let mut out = Projection {
            writer: Some(writer),
            used: 0,
            limit: expected,
        };
        self.project(&mut out)?;
        out.raw("\n")?;
        if out.used != expected {
            return Err(bad("bgp_mrt_output", 0, "projection size changed"));
        }
        Ok(out.used)
    }

    /// Same schema and field order as the existing imported-session query.
    /// A missing session or insufficient output budget writes no bytes.
    pub fn write_session_query_bounded_line(
        &self,
        session: &str,
        writer: &mut dyn Write,
        limit: usize,
    ) -> Result<usize> {
        let mut measure = Projection {
            writer: None,
            used: 0,
            limit,
        };
        self.project_session(session, &mut measure)?;
        measure.raw("\n")?;
        let expected = measure.used;
        let mut out = Projection {
            writer: Some(writer),
            used: 0,
            limit: expected,
        };
        self.project_session(session, &mut out)?;
        out.raw("\n")?;
        if out.used != expected {
            return Err(bad("bgp_mrt_output", 0, "session projection size changed"));
        }
        Ok(out.used)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::render::store::rib::rib_json;
    use crate::rib::adj_rib_in::{AdjRibIn, PathId, RibAction, RibEvent, RibEventKind, RibScope};
    use crate::rib::candidate_state::Prefix;
    use crate::session::observer::{PartitionKind, SourcePartition};
    use pcap_evidence_core::depth::Limits;

    #[test]
    fn large_native_rib_payload_rejects_small_remaining_budget_during_preflight() {
        let mut rib = AdjRibIn::new(Limits::default()).unwrap();
        rib.apply(RibEvent {
            scope: RibScope {
                source: SourcePartition {
                    kind: PartitionKind::Imported,
                    source_id: "large-source".into(),
                    partition_id: "large-partition".into(),
                },
                session: "large-session".into(),
                generation: 0,
                direction: Some(0),
                peer: Some("large-peer".into()),
            },
            record_id: "large-record".into(),
            kind: RibEventKind::Update(vec![RibAction::Announce {
                prefix: Prefix::<String> {
                    afi: 1,
                    safi: 1,
                    length: 24,
                    address: "203.0.113.0".into(),
                },
                path_id: Some(PathId::Absent),
                attributes: std::sync::Arc::new(Json::object([(
                    "source_payload",
                    "a".repeat(128 * 1024).into(),
                )])),
                attribute_identity: std::sync::Arc::new("large-attributes".into()),
            }]),
        })
        .unwrap();
        let mut measure = Projection::new(None, 768);
        let error = project_rib(&rib, None, &mut measure).unwrap_err();
        assert_eq!(error.field, "report_bytes");
        assert!(
            measure.used() < 768,
            "borrowed attribute extent is checked before traversal/output"
        );
        let expected = rib_json(&rib, None)
            .encode_bounded_line(1024 * 1024)
            .unwrap();
        let mut bytes = Vec::new();
        let mut out = Projection::new(Some(&mut bytes), expected.len());
        project_rib(&rib, None, &mut out).unwrap();
        out.raw("\n").unwrap();
        assert_eq!(bytes, expected.as_bytes());
    }

    #[test]
    fn borrowed_string_stream_matches_json_escaping_without_aggregate_buffer() {
        let text = "quote\" slash\\ newline\n return\r tab\t back\x08 form\x0c nul\0 unicodeé中";
        let expected = Json::from(text).encode();
        let mut bytes = Vec::new();
        let mut out = Projection::new(Some(&mut bytes), expected.len());
        out.text(text).unwrap();
        assert_eq!(out.used(), expected.len());
        assert_eq!(bytes, expected.as_bytes());
    }
}
