//! Resolve the requested identities through a single committed revision. The
//! packet selection is per source frame. Multiple candidate identities can
//! name one ambiguous frame without causing a second copy of its bytes.
mod input;
mod scan;
#[cfg(test)]
mod tests;

use crate::{bad, Limits};
use input::Input;
use pcap_evidence_core::{hex, json::Json, Error, Result};
use pcap_evidence_index::{
    build::{SESSIONS, SESSION_FRAMES, UNASSIGNED},
    chain::Chain,
    receipt::Receipt,
    ObjectIdentity,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default)]
pub struct Options {
    pub sessions: Vec<String>,
    pub with_predecessors: bool,
    pub include_ambiguous: bool,
}

#[derive(Debug)]
pub struct Selection {
    pub(crate) members: Vec<Member>,
    pub(crate) sessions: Vec<String>,
    pub(crate) pins: Json,
    pub(crate) boundaries: Vec<Boundary>,
    pub(crate) excluded: Vec<Boundary>,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Boundary {
    pub member: u32,
    /// Before this local frame, or before the member for zero.
    pub frame: u64,
    pub session: String,
    pub reason: &'static str,
}

#[derive(Debug)]
pub struct Member {
    pub number: u32,
    pub directory: PathBuf,
    pub object: ObjectIdentity,
    pub source_sha256: [u8; 32],
    range_sha256: [u8; 32],
    pub frames: BTreeMap<u64, Choice>,
    pub logical: BTreeMap<(u32, u32), u32>,
    pub fragments: BTreeMap<u64, Vec<String>>,
    pub scopes: BTreeMap<String, String>,
}

#[derive(Debug)]
pub struct Choice {
    pub sessions: Vec<String>,
    pub candidate_only: bool,
}

fn decimal(row: &Receipt<'_>, field: &str) -> Result<u64> {
    row.string(field)?.parse().map_err(|_| bad("export_number"))
}

// Charge retained variable-size metadata separately from packet payloads.
// Reading large unrelated session files only needs one bounded line at a time.
struct Budget<'a> {
    limits: &'a Limits,
    available: usize,
    packets: usize,
    fragments: usize,
}

impl<'a> Budget<'a> {
    fn new(limits: &'a Limits) -> Self {
        Self {
            limits,
            available: limits.max_document_bytes,
            packets: 0,
            fragments: 0,
        }
    }

    fn charge(&mut self, n: usize) -> Result<()> {
        self.available = self
            .available
            .checked_sub(n)
            .ok_or_else(|| Error::limit("export_selection_bytes"))?;
        Ok(())
    }

    fn packet(&mut self) -> Result<()> {
        if self.packets >= self.limits.max_packets {
            return Err(Error::limit("export_packets"));
        }
        self.packets += 1;
        Ok(())
    }
}

impl Selection {
    pub fn members(&self) -> &[Member] {
        &self.members
    }

    pub fn sessions(&self) -> &[String] {
        &self.sessions
    }

    pub fn pins(&self) -> &Json {
        &self.pins
    }

    pub fn boundaries(&self) -> &[Boundary] {
        &self.boundaries
    }

    pub fn excluded(&self) -> &[Boundary] {
        &self.excluded
    }

    pub fn single(dir: &Path, options: &Options, limits: &Limits) -> Result<Self> {
        let (input, point) = Input::single(dir, limits)?;
        let mut budget = Budget::new(limits);
        let pins = Json::object([
            ("capture_point", point.into()),
            ("epoch", Json::Null),
            ("revision", Json::Null),
            ("cursor_sequence", Json::Null),
            ("receipts", Json::array([input.pin.clone()])),
        ]);
        budget.charge(pins.encoded_len_bounded(limits.max_document_bytes)?)?;
        scan::select(vec![input], options, pins, &mut budget)
    }

    pub fn chain(
        chain: &Chain,
        revision: u64,
        cursor_sequence: Option<u64>,
        options: &Options,
        limits: &Limits,
    ) -> Result<Self> {
        let view = chain.pin(revision, cursor_sequence)?;
        let declaration = chain.declaration();
        let mut budget = Budget::new(limits);
        let mut inputs = Vec::new();
        let mut receipts = Vec::new();
        let mut base = 0;
        for n in 1..=view.members() {
            let declared = declaration
                .members
                .get(n as usize - 1)
                .ok_or_else(|| bad("export_member"))?;
            let mut input = Input::chained(
                view.resolve_with_ranges(n, limits.max_metadata_records)?,
                declared,
                base,
                limits,
            )?;
            base = base
                .checked_add(input.count)
                .ok_or_else(|| bad("export_frame_base"))?;
            budget.charge(input.pin.encoded_len_bounded(limits.max_document_bytes)?)?;
            budget.charge(input.member.logical.len() * 12)?;
            receipts.push(std::mem::replace(&mut input.pin, Json::Null));
            inputs.push(input);
        }
        let pins = Json::object([
            (
                "capture_point",
                declaration.header.capture_point.as_str().into(),
            ),
            ("epoch", hex::encode(&declaration.header.epoch).into()),
            ("revision", Json::int(revision)),
            ("cursor_sequence", Json::int(view.sequence())),
            ("receipts", Json::Array(receipts)),
        ]);
        pins.encoded_len_bounded(limits.max_document_bytes)?;
        scan::select(inputs, options, pins, &mut budget)
    }
}

/// Resolve one standalone source through the receipt and version binding.
/// An audit should never treat an unbound range-index file as its authority.
pub fn verified_source(dir: &Path, limits: &Limits) -> Result<Member> {
    Ok(Input::single(dir, limits)?.0.member)
}
