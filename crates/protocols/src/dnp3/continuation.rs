//! DNP3 transport-segment assembly for the continuation parser: one assembly
//! per link address pair across stream units, with duplicate witnesses and
//! the retained-byte budget. Distinct from the root decoder's private `transport`
//! state machine, whose rejection and witness reporting differ.
use crate::depth::{continuation::report_limits, model::*};
use pcap_evidence_core::{json::Json, provenance::EvidenceBytes, Error, Result};
use std::collections::BTreeMap;

struct Assembly {
    last: u8,
    last_bytes: Vec<u8>,
    pending: EvidenceBytes,
    wire: EvidenceBytes,
    direction: bool,
}
/// Open transport assemblies keyed by (source, destination).
#[derive(Default)]
pub(crate) struct Transports {
    assemblies: BTreeMap<(u16, u16), Assembly>,
}
impl Transports {
    /// One CRC-checked link frame. `None` while a fragment continues.
    pub(crate) fn unit(&mut self, raw: &EvidenceBytes, l: &Limits) -> Result<Option<Report>> {
        let (frame, _) = crate::dnp3::parse_link(raw, 0, 0)?;
        let key = (frame.source(), frame.destination());
        if let Some((code, field)) = crate::dnp3::workflow::link_issue(
            frame.control(),
            frame.source(),
            frame.destination(),
            frame.user_data().len(),
        ) {
            return Err(pcap_evidence_core::Error::new(
                code,
                0,
                field,
                "link metadata cannot authorize application bytes",
            ));
        }
        if frame.user_data().is_empty() {
            let mut report = Report::new("dnp3.link", raw, l)?;
            report.add(
                "link_workflow",
                crate::report::as_json(crate::dnp3::workflow::link(raw, report_limits(l))),
                0..raw.len(),
                "shared_root_link_decoder",
            )?;
            return Ok(Some(report));
        }
        // Account all active DNP state, not merely this address pair.
        let retained = self.assemblies.values().try_fold(0usize, |n, s| {
            n.checked_add(s.pending.len())
                .and_then(|n| n.checked_add(s.wire.len()))
                .and_then(|n| n.checked_add(s.last_bytes.len()))
                .ok_or_else(|| Error::limit("dnp_retained_bytes"))
        })?;
        let additional = raw
            .len()
            .checked_add(frame.user_data().len().saturating_mul(2))
            .ok_or_else(|| Error::limit("dnp_retained_bytes"))?;
        if retained
            .checked_add(additional)
            .is_none_or(|n| n > l.retained_bytes)
        {
            return Err(Error::limit("dnp_retained_bytes"));
        }
        let b = frame.user_data().data();
        let ctl = b[0];
        let seq = ctl & 63;
        if let Some(state) = self.assemblies.get_mut(&key) {
            if state.direction != frame.link_control().direction {
                return Err(bad(
                    "dnp_link_direction_conflict",
                    0,
                    "direction changed within transport assembly",
                ));
            }
            if seq == state.last && state.last_bytes.as_slice() == b {
                if state.wire.spans().len().saturating_add(raw.spans().len()) > l.spans {
                    return Err(Error::limit("dnp_transport_spans"));
                }
                state.wire.append(raw, l.input_bytes)?;
                let mut duplicate = Report::new("dnp3.transport_duplicate", raw, l)?;
                duplicate.note(
                    Status::Observed,
                    "duplicate_transport_segment_not_appended",
                    0,
                    raw.len(),
                )?;
                return Ok(Some(duplicate));
            }
        }
        if ctl & 64 != 0 {
            if self.assemblies.len() >= l.active && !self.assemblies.contains_key(&key) {
                return Err(Error::limit("dnp_transport_sessions"));
            }
            if self.assemblies.contains_key(&key) {
                return Err(bad(
                    "dnp_transport",
                    0,
                    "new FIR interrupts unfinished transport fragment",
                ));
            }
            self.assemblies.insert(
                key,
                Assembly {
                    last: seq,
                    last_bytes: b.to_vec(),
                    pending: frame.user_data().slice(1..frame.user_data().len())?,
                    wire: raw.clone(),
                    direction: frame.link_control().direction,
                },
            );
        } else {
            let Some(state) = self.assemblies.get_mut(&key) else {
                return Err(bad("dnp_transport", 0, "missing first transport segment"));
            };
            if seq != (state.last + 1) & 63 {
                // Keep prior source witnesses for cut(), never silently
                // discard them or use a later segment to fill the hole.
                return Err(bad(
                    "dnp_transport_sequence_discontinuity",
                    0,
                    "missing/reordered/conflicting segment; cut required",
                ));
            }
            if state.wire.spans().len().saturating_add(raw.spans().len()) > l.spans {
                return Err(Error::limit("dnp_transport_spans"));
            }
            state.wire.append(raw, l.input_bytes)?;
            state.pending.append(
                &frame.user_data().slice(1..frame.user_data().len())?,
                l.input_bytes,
            )?;
            if state.pending.spans().len() > l.spans {
                return Err(Error::limit("dnp_transport_spans"));
            }
            state.last = seq;
            state.last_bytes = b.to_vec();
        }
        if ctl & 128 == 0 {
            return Ok(None);
        }
        let state = self
            .assemblies
            .get(&key)
            .ok_or_else(|| bad("dnp_transport", 0, "missing completed state"))?;
        let b = state.pending.data();
        need(b, 2, "dnp_application")?;
        let function = b[1];
        let header = if matches!(function, 0x81 | 0x82) {
            4
        } else {
            2
        };
        need(b, header, "dnp_application")?;
        let objects = state.pending.slice(header..state.pending.len())?;
        let single = b[0] & 0xc0 == 0xc0;
        // Keep the separately declared deep file subset; standard objects
        // use the root decoder rather than a second layout table.
        let legacy_file = single
            && function != 29
            && (matches!(function, 25..=30) || objects.data().first() == Some(&70));
        let mut report = if legacy_file {
            crate::dnp3::depth::objects(&objects, function, l)?
        } else {
            Report::new("dnp3.objects", &objects, l)?
        };
        let root = crate::dnp3::workflow::application(&state.pending, report_limits(l))?;
        let status = match root.status() {
            crate::report::Status::DecodedSubset => Status::Observed,
            crate::report::Status::Incomplete => Status::Incomplete,
            crate::report::Status::Unsupported => Status::Unsupported,
            crate::report::Status::Rejected => Status::Rejected,
            crate::report::Status::Limited => Status::Limited,
        };
        if status != Status::Observed {
            report.note(
                status,
                if single {
                    "root_workflow_subset_stopped"
                } else {
                    "application_fragment_needs_verified_message_assembly"
                },
                0,
                objects.len(),
            )?;
        }
        report.add(
            "root_application_workflow",
            root.json()?,
            0..0,
            "shared_root_decoder_on_upstream_application_evidence",
        )?;
        report.add(
            "application_evidence",
            pcap_evidence_core::provenance::Evidence::bytes(&state.pending).json(),
            0..0,
            "exact_transport_reassembled_apdu_including_header",
        )?;
        report.add(
            "link_frame_evidence",
            pcap_evidence_core::provenance::Evidence::bytes(&state.wire).json(),
            0..0,
            "crc_validated_link_frames_including_duplicate_witnesses",
        )?;
        report.add(
            "upstream_application_fragment",
            Json::object([
                ("source", key.0.into()),
                ("destination", key.1.into()),
                ("control", b[0].into()),
                ("function", function.into()),
                (
                    "header_evidence",
                    pcap_evidence_core::provenance::Evidence::bytes(
                        &state.pending.slice(0..header)?,
                    )
                    .json(),
                ),
            ]),
            0..0,
            "validated_transport_fragment_dependency",
        )?;
        self.assemblies.remove(&key);
        Ok(Some(report))
    }
    pub(crate) fn is_empty(&self) -> bool {
        self.assemblies.is_empty()
    }
    /// Remove every assembly and return its application and wire evidence.
    pub(crate) fn take_evidence(&mut self) -> Vec<EvidenceBytes> {
        std::mem::take(&mut self.assemblies)
            .into_values()
            .flat_map(|s| [s.pending, s.wire])
            .collect()
    }
}
