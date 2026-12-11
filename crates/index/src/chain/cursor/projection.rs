//! A read-only summary. The binary cursor remains the authoritative record.
use super::*;
use pcap_evidence_core::{hex, json::Json};

fn head(entry: Entry) -> Json {
    Json::object([
        ("revision", Json::int(entry.revision)),
        ("member", entry.member.into()),
        (
            "status",
            match entry.status {
                Status::Committed => "committed",
                Status::Gap => "gap",
            }
            .into(),
        ),
        ("receipt", hex::encode(&entry.receipt).into()),
        ("checkpoint", hex::encode(&entry.checkpoint).into()),
    ])
}

fn outcome(item: Outcome) -> Json {
    match item {
        Outcome::Switched {
            revision,
            before_fence,
            lag,
            failed_swaps,
        } => Json::object([
            ("status", "switched".into()),
            ("revision", Json::int(revision)),
            ("before_fence", before_fence.into()),
            ("lag", lag.into()),
            ("failed_swaps", failed_swaps.into()),
        ]),
        Outcome::RepairFailed {
            revision,
            reason,
            failed_swaps,
        } => Json::object([
            ("status", "repair_failed".into()),
            ("revision", Json::int(revision)),
            (
                "reason",
                match reason {
                    Failure::FenceContention => "fence_contention",
                    Failure::MemberGone => "member_gone",
                    Failure::IndexingFailed => "indexing_failed",
                }
                .into(),
            ),
            ("failed_swaps", failed_swaps.into()),
        ]),
    }
}

impl<T> Snapshot<T> {
    /// Project progress and the current committed head without publishing
    /// receipts from an unfinished repair.
    pub fn json(&self) -> Json {
        let pending = self.state.repair.as_ref().map_or(Json::Null, |p| {
            Json::object([
                ("revision", Json::int(p.branch.root.revision)),
                ("first_member", p.first.into()),
                ("next_member", p.branch.next.into()),
                ("target", p.target.into()),
                ("switch_pending", p.lag.is_some().into()),
                ("lag", Json::opt_int(p.lag)),
            ])
        });
        Json::object([
            ("schema", "pcap-evidence.chain-cursor.v1".into()),
            ("header", hex::encode(&self.state.header).into()),
            ("cursor_sequence", Json::int(self.sequence())),
            ("revision", Json::int(self.revision())),
            ("next_member", self.next_member().into()),
            ("head", self.head().map_or(Json::Null, head)),
            (
                "sealed_pages",
                self.state.current.last.map_or(0, |p| p.number).into(),
            ),
            (
                "tail_entries",
                (self.state.current.tail.len() as u32).into(),
            ),
            ("pending", pending),
            ("outcome", self.outcome().map_or(Json::Null, outcome)),
        ])
    }
}
