//! Source-ordered evidence visitor over verified PCBMRT02 records. This path
//! retains one record, its actual active PIT, and capped BGP4MP session grammar.
//! It never accumulates observations or derived RIB history.
use crate::budget::Meter;
use crate::import::mrt::container::{Bgp4mpPayload, MrtBatch, MrtBody, MrtRecord, MrtTime, SCHEMA};
use crate::model::source::ImportContinuityCut;
use crate::render::store::mrt_stream::record_event;
use crate::rib::candidate_state::ImportedUpdate;
use crate::store::mrt_blob::MrtReplayOptions;
use crate::store::mrt_stream::{self as store, MrtStreamLimits, StreamReceipt};
use pcap_evidence_core::depth::Limits;
use pcap_evidence_core::{json::Json, sha256, Error, ErrorCode, Result};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

/// Borrowed evidence from one exact source record. A callback must treat every
/// row as provisional until visit_verified returns its final matching receipt.
/// On any error discard the provisional sink, including already-written rows.
pub struct StreamEvent<'a> {
    pub receipt: &'a StreamReceipt,
    /// Zero-based source ordinal, independent of storage or I/O chunk boundaries.
    pub record_ordinal: u64,
    pub record_offset: u64,
    pub record_bytes: u64,
    /// Exact common-header discriminator; ET with absent/invalid microseconds
    /// must remain distinguishable from ordinary seconds-only records.
    pub record_type: u16,
    pub subtype: u16,
    pub record_sha256: &'a str,
    pub time: MrtTime,
    pub entry_index: Option<usize>,
    pub originated_seconds: Option<u32>,
    pub event: &'a Json,
    pub observation: Option<&'a Json>,
    /// Exact decoder-owned continuity cuts, including before the first route.
    /// These are provisional like the event and are not journal predecessors.
    pub continuity_cuts: &'a [ImportContinuityCut],
}
struct VisitorBudget {
    work: Meter<u64>,
    output: Meter<u64>,
    high: usize,
    retained_base: usize,
    retained_cap: usize,
}
/// One row's evidence from one source record, before it is charged.
struct Row<'a> {
    receipt: &'a StreamReceipt,
    ordinal: u64,
    record: &'a MrtRecord,
    /// The RIB entry this row describes, if any.
    entry: Option<usize>,
    event: &'a Json,
    observation: Option<&'a Json>,
    continuity_cuts: &'a [ImportContinuityCut],
}
impl VisitorBudget {
    fn emit<F: FnMut(StreamEvent<'_>) -> Result<()>>(
        &mut self,
        row: Row<'_>,
        state: &crate::import::mrt::bgp4mp_replay::ReplayState,
        deep: &Limits,
        visitor: &mut F,
    ) -> Result<()> {
        let Row {
            receipt,
            ordinal,
            record,
            entry,
            event,
            observation,
            continuity_cuts,
        } = row;
        let mut cut_bytes = 0usize;
        for cut in continuity_cuts {
            cut_bytes = cut_bytes
                .checked_add(
                    cut.context
                        .retained_charge()?
                        .checked_add(cut.record_id.len())
                        .and_then(|n| n.checked_add(cut.reason.len()))
                        .ok_or_else(|| Error::limit("mrt_stream_retained"))?,
                )
                .ok_or_else(|| Error::limit("mrt_stream_retained"))?;
        }
        let session_bytes = state.retained_bytes(deep)?;
        let retained = self
            .retained_base
            .checked_add(session_bytes)
            .and_then(|n| n.checked_add(cut_bytes))
            .and_then(|n| n.checked_add(crate::budget::json_memory(event)))
            .and_then(|n| n.checked_add(observation.map_or(0, crate::budget::json_memory)))
            .filter(|n| *n <= self.retained_cap)
            .ok_or_else(|| Error::limit("mrt_stream_retained"))?;
        self.high = self.high.max(retained);
        self.work.charge(
            (cut_bytes as u64)
                .checked_mul(8)
                .ok_or_else(|| Error::limit("mrt_stream_work"))?,
        )?;
        let remaining = self.output.limit().saturating_sub(self.output.used());
        let cap = usize::try_from(remaining).unwrap_or(usize::MAX);
        let mut size = event.encoded_len_bounded(cap)? as u64;
        if let Some(observation) = observation {
            size = size
                .checked_add(observation.encoded_len_bounded(cap)? as u64)
                .ok_or_else(|| Error::limit("mrt_stream_output"))?;
        }
        self.output.charge(size)?;
        self.work.charge(
            size.checked_mul(16)
                .ok_or_else(|| Error::limit("mrt_stream_work"))?,
        )?;
        let originated_seconds = entry.and_then(|index| match &record.body {
            MrtBody::Rib(r) => r.entries.get(index).map(|e| e.originated_seconds),
            _ => None,
        });
        visitor(StreamEvent {
            receipt,
            record_ordinal: ordinal,
            record_offset: record.offset,
            record_bytes: u64::from(record.length) + 12,
            record_type: record.record_type,
            subtype: record.subtype,
            record_sha256: &record.sha256,
            time: record.time,
            entry_index: entry,
            originated_seconds,
            event,
            observation,
            continuity_cuts,
        })
    }
}

/// Complete semantic container verification precedes the first callback.
/// Replay then performs a second full verification and compares terminal source
/// identity again. Callback effects are caller-owned provisional output until
/// this returns success. Concurrent mutation may invalidate the second pass.
pub fn visit_verified<R: Read + Seek, F: FnMut(StreamEvent<'_>) -> Result<()>>(
    reader: &mut R,
    limits: &MrtStreamLimits,
    deep_limits: &Limits,
    options: &MrtReplayOptions,
    mut visitor: F,
) -> Result<StreamReceipt> {
    limits.validate()?;
    deep_limits.validate()?;
    let verified = store::verify_stream(reader, limits)?;
    let mut effective = deep_limits.clone();
    effective.active = effective.active.min(limits.sessions);
    let mut budget = VisitorBudget {
        work: Meter::new(limits.work, "mrt_stream_work"),
        output: Meter::new(limits.output_bytes, "mrt_stream_output"),
        high: verified.high_water_bytes,
        retained_base: 0,
        retained_cap: deep_limits.retained_bytes,
    };
    // Reserve both complete verification scans before emitting any rows.
    budget.work.charge(
        verified
            .work_used
            .checked_mul(2)
            .ok_or_else(|| Error::limit("mrt_stream_work"))?,
    )?;
    let mut state = crate::import::mrt::bgp4mp_replay::ReplayState::with_layout(
        options.peer_relationship,
        options.session_context,
        options.evidence_layout,
    );
    let mut pit: Option<MrtRecord> = None;
    reader.seek(SeekFrom::Start(0)).map_err(Error::io)?;
    let second = store::scan(reader, limits, |ordinal, _offset, raw, record| {
        let index =
            usize::try_from(ordinal).map_err(|_| Error::limit("mrt_stream_record_ordinal"))?;
        budget.work.charge(
            (raw.len() as u64)
                .checked_mul(64)
                .ok_or_else(|| Error::limit("mrt_stream_work"))?,
        )?;
        if record.record_type != 13 || !matches!(record.subtype,1..=6|8..=12) {
            pit = None;
        }
        if matches!(record.body, MrtBody::PeerIndex(_)) {
            pit = None;
        }
        let pit_memory = pit.as_ref().map_or(0, store::record_memory);
        let record_memory = store::record_memory(&record);
        let mut records = Vec::with_capacity(2);
        if let Some(old) = pit.take() {
            records.push(old);
        }
        let record_index = records.len();
        records.push(record);
        let mut batch = MrtBatch {
            schema: SCHEMA,
            source: verified.source.clone(),
            sha256: verified.sha256.clone(),
            byte_length: verified.byte_length,
            source_authenticated: false,
            records,
            retained_bytes: 0,
            work_charge: 0,
            output_charge: 0,
        };
        budget.retained_base = raw
            .len()
            .checked_add(pit_memory)
            .and_then(|n| n.checked_add(record_memory))
            .and_then(|n| {
                n.checked_add(batch.records.capacity() * std::mem::size_of::<MrtRecord>())
            })
            .and_then(|n| {
                n.checked_add(
                    batch.source.source_id.capacity()
                        + batch.source.checkpoint_id.capacity()
                        + batch.sha256.capacity(),
                )
            })
            .filter(|n| *n < deep_limits.retained_bytes)
            .ok_or_else(|| Error::limit("mrt_stream_retained"))?;
        effective.retained_bytes = deep_limits.retained_bytes - budget.retained_base;
        let record = &batch.records[record_index];
        match &record.body {
            MrtBody::Rib(rib) if !rib.entries.is_empty() => {
                for entry in 0..rib.entries.len() {
                    let observation = batch.normalize_rib_entry_with_layout(
                        record_index,
                        entry,
                        options.evidence_layout,
                        &effective,
                    )?;
                    let event = record_event(
                        record,
                        if observation.is_some() {
                            "rib_entry"
                        } else {
                            "unsupported_rib_entry"
                        },
                    );
                    let row = Row {
                        receipt: &verified,
                        ordinal,
                        record,
                        entry: Some(entry),
                        event: &event,
                        observation: observation.as_ref(),
                        continuity_cuts: &[],
                    };
                    budget.emit(row, &state, &effective, &mut visitor)?;
                }
            }
            MrtBody::Bgp4mp(b) => match &b.payload {
                Bgp4mpPayload::Message(embedded) => {
                    let range = batch
                        .bgp4mp_message_source_range(record_index)?
                        .ok_or_else(|| {
                            Error::new(
                                ErrorCode::Invariant,
                                record.offset,
                                "mrt_stream_message_range",
                                "message range absent",
                            )
                        })?;
                    let start = usize::try_from(range.start - record.offset)
                        .map_err(|_| Error::limit("mrt_stream_message_range"))?;
                    let end = usize::try_from(range.end - record.offset)
                        .map_err(|_| Error::limit("mrt_stream_message_range"))?;
                    let original = raw
                        .get(start..end)
                        .ok_or_else(|| Error::limit("mrt_stream_message_range"))?;
                    if original != embedded.as_slice()
                        || range.sha256.as_deref()
                            != Some(sha256::hex(&sha256::digest(original)).as_str())
                    {
                        return Err(Error::new(
                            ErrorCode::SourceMismatch,
                            record.offset,
                            "mrt_stream_message_range",
                            "message differs from original source",
                        ));
                    }
                    let replay = crate::import::mrt::bgp4mp_replay::replay_message_record(
                        &batch, index, record, range, &effective, &mut state,
                    )?;
                    let (mut cuts, cut_work) = state.continuity_cuts(
                        &batch,
                        index,
                        record,
                        &replay.event,
                        replay.continuity_gap.as_ref(),
                        &effective,
                    )?;
                    // Streaming has no native reducer. Keep the normalized
                    // owner's initial typed cut in its source evidence row.
                    if let Some(gap) = replay.continuity_gap {
                        let mut bytes = state.retained_bytes(&effective)?;
                        for cut in cuts.iter().chain(std::iter::once(&gap)) {
                            bytes = bytes
                                .checked_add(cut.context.retained_charge()?)
                                .and_then(|n| n.checked_add(cut.record_id.len()))
                                .and_then(|n| n.checked_add(cut.reason.len()))
                                .filter(|n| *n <= effective.retained_bytes)
                                .ok_or_else(|| Error::limit("mrt_stream_retained"))?;
                        }
                        if cuts.len() >= effective.elements {
                            return Err(Error::limit("mrt_stream_retained"));
                        }
                        cuts.try_reserve(1)
                            .map_err(|_| Error::limit("mrt_stream_retained"))?;
                        cuts.push(gap);
                    }
                    budget.work.charge(cut_work as u64)?;
                    // Render and drop the typed record: the budget charges
                    // what the row retains, which is the rendering only.
                    let observation = replay.observation.map(ImportedUpdate::into_json);
                    let row = Row {
                        receipt: &verified,
                        ordinal,
                        record,
                        entry: None,
                        event: replay.event.json(),
                        observation: observation.as_ref(),
                        continuity_cuts: &cuts,
                    };
                    budget.emit(row, &state, &effective, &mut visitor)?;
                }
                Bgp4mpPayload::State { .. } => {
                    let event = crate::import::mrt::bgp4mp_replay::replay_state_record(
                        &batch, index, record, &effective, &mut state,
                    )?;
                    let (cuts, cut_work) =
                        state.continuity_cuts(&batch, index, record, &event, None, &effective)?;
                    budget.work.charge(cut_work as u64)?;
                    let row = Row {
                        receipt: &verified,
                        ordinal,
                        record,
                        entry: None,
                        event: event.json(),
                        observation: None,
                        continuity_cuts: &cuts,
                    };
                    budget.emit(row, &state, &effective, &mut visitor)?;
                }
            },
            MrtBody::Opaque {
                reason: "malformed_bgp4mp_record",
                ..
            } => {
                let event = crate::import::mrt::bgp4mp_replay::replay_malformed_record(
                    &batch, index, record, &effective, &mut state,
                )?;
                let (cuts, cut_work) =
                    state.continuity_cuts(&batch, index, record, &event, None, &effective)?;
                budget.work.charge(cut_work as u64)?;
                let row = Row {
                    receipt: &verified,
                    ordinal,
                    record,
                    entry: None,
                    event: event.json(),
                    observation: None,
                    continuity_cuts: &cuts,
                };
                budget.emit(row, &state, &effective, &mut visitor)?;
            }
            _ => {
                let kind = match &record.body {
                    MrtBody::PeerIndex(_) => "peer_index",
                    MrtBody::Rib(_) => "empty_rib",
                    _ => "opaque_record",
                };
                let event = record_event(record, kind);
                let row = Row {
                    receipt: &verified,
                    ordinal,
                    record,
                    entry: None,
                    event: &event,
                    observation: None,
                    continuity_cuts: &[],
                };
                budget.emit(row, &state, &effective, &mut visitor)?;
            }
        }
        if matches!(batch.records[record_index].body, MrtBody::PeerIndex(_)) {
            pit = batch.records.pop();
        } else if record_index == 1 {
            batch.records.pop();
            pit = batch.records.pop();
        }
        Ok(())
    })?;
    if !verified.same_identity(&second) {
        return Err(Error::new(
            ErrorCode::SourceMismatch,
            0,
            "mrt_stream_changed",
            "source store changed between verification passes",
        ));
    }
    let mut receipt = second;
    receipt.high_water_bytes = receipt.high_water_bytes.max(budget.high);
    receipt.work_used = budget.work.used();
    receipt.output_bytes = budget.output.used();
    Ok(receipt)
}
pub fn visit_verified_path<F: FnMut(StreamEvent<'_>) -> Result<()>>(
    path: &Path,
    limits: &MrtStreamLimits,
    deep_limits: &Limits,
    options: &MrtReplayOptions,
    visitor: F,
) -> Result<StreamReceipt> {
    visit_verified(
        &mut File::open(path).map_err(Error::io)?,
        limits,
        deep_limits,
        options,
        visitor,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rib::candidate_state::Observation;

    /// One BGP4MP MESSAGE_AS4 record carrying an UPDATE that announces three
    /// IPv4 prefixes with one set of path attributes.
    fn three_prefix_update() -> Vec<u8> {
        let mut attributes = vec![0x40, 1, 1, 0, 0x40, 2, 6, 2, 1];
        attributes.extend_from_slice(&65001u32.to_be_bytes());
        attributes.extend_from_slice(&[0x40, 3, 4, 192, 0, 2, 9]);
        let mut update = 0u16.to_be_bytes().to_vec();
        update.extend_from_slice(&u16::try_from(attributes.len()).unwrap().to_be_bytes());
        update.extend_from_slice(&attributes);
        for third in 0..3u8 {
            update.extend_from_slice(&[24, 198, 51, third]);
        }
        let mut message = vec![0xff; 16];
        message.extend_from_slice(&u16::try_from(19 + update.len()).unwrap().to_be_bytes());
        message.push(2);
        message.extend_from_slice(&update);
        let mut body = Vec::new();
        body.extend_from_slice(&65001u32.to_be_bytes());
        body.extend_from_slice(&65000u32.to_be_bytes());
        body.extend_from_slice(&[0, 1, 0, 1, 198, 51, 100, 1, 198, 51, 100, 2]);
        body.extend_from_slice(&message);
        let mut record = 1_700_000_000u32.to_be_bytes().to_vec();
        record.extend_from_slice(&16u16.to_be_bytes());
        record.extend_from_slice(&4u16.to_be_bytes());
        record.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes());
        record.extend_from_slice(&body);
        record
    }

    #[test]
    fn routes_read_back_from_shared_attributes_share_them() {
        let source = three_prefix_update();
        let limits = MrtStreamLimits::default();
        let mut stored = Vec::new();
        store::write_stream(
            &mut source.as_slice(),
            &mut stored,
            u64::try_from(source.len()).unwrap(),
            crate::import::mrt::container::MrtSource {
                source_id: "collector-a".into(),
                checkpoint_id: "dump-1".into(),
            },
            &limits,
        )
        .unwrap();
        let deep = crate::budget::Profile::default().state().unwrap();
        let options = MrtReplayOptions {
            session_context: crate::model::status::SessionContext::MrtSubtype,
            evidence_layout: crate::store::mrt_blob::EvidenceLayout::SharedV3,
            ..MrtReplayOptions::default()
        };
        let mut observations = Vec::new();
        visit_verified(
            &mut std::io::Cursor::new(stored),
            &limits,
            &deep,
            &options,
            |event| {
                if let Some(observation) = event.observation {
                    observations.push(observation.clone());
                }
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(observations.len(), 1);
        let observation = Observation::from_normalized(&observations[0], None, &deep).unwrap();
        let routes = observation.routes();
        assert_eq!(routes.len(), 3);
        for route in &routes[1..] {
            assert!(std::ptr::eq(routes[0].attributes(), route.attributes()));
            assert!(std::ptr::eq(
                routes[0].attribute_identity(),
                route.attribute_identity()
            ));
        }
        // The candidate-state and replay-feed documents carry route-evidence.v2.
        let mut state = crate::rib::candidate_state::CandidateState::new(deep.clone()).unwrap();
        assert_eq!(
            state.apply(observation).unwrap_err().field,
            "bgp_state_route_evidence"
        );
        assert_eq!(
            crate::analysis::replay::FeedRecord::from_normalized(
                0,
                &observations[0],
                crate::analysis::association::Coverage::DeclaredComplete,
                &deep,
            )
            .unwrap_err()
            .field,
            "bgp_replay_route_evidence"
        );
    }
}
