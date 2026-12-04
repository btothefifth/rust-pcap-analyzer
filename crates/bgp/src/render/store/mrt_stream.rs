//! The `PCBMRT02` stream store documents: its receipt and the per-record
//! events of its evidence visitor.
use crate::import::mrt::container::{MrtBody, MrtRecord};
use crate::render::claims;
use crate::store::mrt_stream::StreamReceipt;
use pcap_evidence_core::json::{Integer, Json};

impl StreamReceipt {
    pub fn json(&self) -> Json {
        claims::object!([
            ("schema", "pcap-evidence.bgp.mrt-stream-receipt.v3".into()),
            ("source_id", self.source.source_id.clone().into()),
            ("checkpoint_id", self.source.checkpoint_id.clone().into()),
            ("source_sha256", self.sha256.clone().into()),
            ("source_bytes", self.byte_length.json()),
            ("record_count", self.record_count.json()),
            ("final_chain", self.final_chain.clone().into()),
            ("seal", self.seal.clone().into()),
            ("high_water_bytes", (self.high_water_bytes as u64).json()),
            ("work_used", self.work_used.json()),
            ("output_bytes", self.output_bytes.json()),
            ..claims::MRT_STREAM_RECEIPT,
        ])
    }
}

/// The `pcap-evidence.bgp.mrt-stream-event.v2` event of one source record
/// that carries no session event of its own.
pub(crate) fn record_event(record: &MrtRecord, kind: &str) -> Json {
    let reason = match &record.body {
        MrtBody::Opaque { reason, .. } => Some(*reason),
        _ => None,
    };
    claims::object!([
        ("schema", "pcap-evidence.bgp.mrt-stream-event.v2".into()),
        ("kind", kind.into()),
        ("record_type", record.record_type.into()),
        ("subtype", record.subtype.into()),
        ("reason", reason.map_or(Json::Null, Json::from)),
        ..claims::MRT_STREAM_EVENT,
    ])
}
