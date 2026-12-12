//! Spanning tree (IEEE 802.1D/Q BPDUs). Both projections read one bounded
//! advertisement. This is the transmitted layout, without bridge fallback
//! rules for malformed BPDUs or versions outside the selected profile.
pub mod depth;
pub mod frame;

use crate::framing::{be16, be32, item::Item};
use pcap_evidence_core::{
    depth::{bad, need},
    hex,
    json::Json,
    Result,
};
use std::ops::Range;

/// The BPDU kinds by protocol version and BPDU type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Bpdu {
    /// Version 0, type 0x00.
    Configuration,
    /// Version 0, type 0x80.
    TopologyChange,
    /// Version 2, type 0x02 (RSTP).
    Rapid,
    /// Version 3, type 0x02 (MSTP).
    MultipleInstance,
}
impl Bpdu {
    /// The kind of a BPDU whose protocol identifier is zero.
    pub fn classify(version: u8, bpdu_type: u8) -> Option<Self> {
        Some(match (version, bpdu_type) {
            (0, 0) => Self::Configuration,
            (0, 0x80) => Self::TopologyChange,
            (2, 2) => Self::Rapid,
            (3, 2) => Self::MultipleInstance,
            _ => return None,
        })
    }
    /// Octets before any MSTI records: the configuration fields end at 35 and
    /// RSTP adds the version-1 length octet; MSTP's fixed part ends at 102.
    pub fn fixed_len(self) -> usize {
        match self {
            Self::TopologyChange => 4,
            Self::Configuration => 35,
            Self::Rapid => 36,
            Self::MultipleInstance => 102,
        }
    }
}

const MAX_INSTANCES: usize = 64;
const INSTANCE_SIZE: usize = 16;
const MST_START: usize = 38;

struct Message<'a> {
    kind: Option<Bpdu>,
    bytes: &'a [u8],
    count: usize,
}

// Timers have different field names in the two contracts. The product
// profile also fingerprints the full configuration name, including padding.
enum Value<'a> {
    Unsigned(u32),
    InstanceCount(usize),
    Flag(bool),
    Timer(&'static str, u16),
    Bridge(&'a [u8]),
    Name(&'a [u8]),
    Digest(&'a [u8]),
}

impl<'a> Message<'a> {
    fn read(b: &'a [u8]) -> Result<Self> {
        need(b, 4, "bpdu")?;
        if be16(b, 0) != 0 {
            return Err(bad("stp_protocol", 0, "nonzero protocol identifier"));
        }
        let kind = Bpdu::classify(b[2], b[3]);
        let mut end = kind.map_or(4, Bpdu::fixed_len);
        let mut count = 0;
        if matches!(kind, Some(Bpdu::Rapid | Bpdu::MultipleInstance)) {
            need(b, Bpdu::Rapid.fixed_len(), "rstp_version1_length")?;
            if b[35] != 0 {
                return Err(bad("rstp_length", 35, "version1 length must be zero"));
            }
        }
        if kind == Some(Bpdu::MultipleInstance) {
            need(b, MST_START, "mstp_length")?;
            // The length excludes the length word itself. The first 64
            // octets cover the configuration identifier and CIST fields.
            let length = usize::from(be16(b, 36));
            let fixed = end - MST_START;
            if length < fixed || (length - fixed) % INSTANCE_SIZE != 0 {
                return Err(bad("mstp_length", 36, "MSTI record alignment"));
            }
            count = (length - fixed) / INSTANCE_SIZE;
            if count > MAX_INSTANCES {
                return Err(bad("mstp_instances", 36, "more than 64 MSTI records"));
            }
            end = MST_START + length;
            need(b, end, "mstp_records")?;
            if b[38] != 0 {
                return Err(bad(
                    "mst_configuration_format",
                    38,
                    "unsupported format selector",
                ));
            }
        } else {
            need(b, end, "stp_bpdu")?;
        }
        Ok(Self {
            kind,
            bytes: &b[..end],
            count,
        })
    }

    fn fields(
        &self,
        mut emit: impl FnMut(&'static str, Value<'a>, Range<usize>) -> Result<()>,
    ) -> Result<()> {
        use Value::*;
        let b = self.bytes;
        emit("protocol_id", Unsigned(be16(b, 0).into()), 0..2)?;
        emit("version", Unsigned(b[2].into()), 2..3)?;
        emit("bpdu_type", Unsigned(b[3].into()), 3..4)?;
        let Some(kind) = self.kind else { return Ok(()) };
        if kind == Bpdu::TopologyChange {
            return Ok(());
        }

        let flags = b[4];
        emit("flags", Unsigned(flags.into()), 4..5)?;
        emit("topology_change", Flag(flags & 1 != 0), 4..5)?;
        if kind == Bpdu::Configuration {
            emit("topology_change_ack", Flag(flags & 0x80 != 0), 4..5)?;
        } else {
            emit("port_role", Unsigned(((flags >> 2) & 3).into()), 4..5)?;
            for (name, set) in rapid_flags(flags) {
                emit(name, Flag(set), 4..5)?;
            }
        }
        emit("root_id", Bridge(&b[5..13]), 5..13)?;
        emit("root_path_cost", Unsigned(be32(b, 13)), 13..17)?;
        let id = if kind == Bpdu::MultipleInstance {
            "cist_regional_root_id"
        } else {
            "bridge_id"
        };
        emit(id, Bridge(&b[17..25]), 17..25)?;
        emit("port_id", Unsigned(be16(b, 25).into()), 25..27)?;
        for (name, ticks, p) in [
            ("message_age", "message_age_ticks_256", 27),
            ("max_age", "max_age_ticks_256", 29),
            ("hello_time", "hello_time_ticks_256", 31),
            ("forward_delay", "forward_delay_ticks_256", 33),
        ] {
            emit(name, Timer(ticks, be16(b, p)), p..p + 2)?;
        }
        if kind != Bpdu::Configuration {
            emit("version1_length", Unsigned(b[35].into()), 35..36)?;
        }
        if kind == Bpdu::MultipleInstance {
            emit("version3_length", Unsigned(be16(b, 36).into()), 36..38)?;
            emit("mst_configuration_format", Unsigned(b[38].into()), 38..39)?;
            emit("mst_configuration_name", Name(&b[39..71]), 39..71)?;
            emit("mst_revision", Unsigned(be16(b, 71).into()), 71..73)?;
            emit("mst_digest", Digest(&b[73..89]), 73..89)?;
            emit(
                "cist_internal_root_path_cost",
                Unsigned(be32(b, 89)),
                89..93,
            )?;
            emit("cist_bridge_id", Bridge(&b[93..101]), 93..101)?;
            emit("remaining_hops", Unsigned(b[101].into()), 101..102)?;
            emit("mst_instance_count", InstanceCount(self.count), 36..38)?;
        }
        Ok(())
    }

    fn instances(&self) -> impl Iterator<Item = (Range<usize>, Json)> + 'a {
        let b = self.bytes;
        (0..self.count).map(move |index| {
            let p = Bpdu::MultipleInstance.fixed_len() + index * INSTANCE_SIZE;
            let flags = b[p];
            let mut item = Item::default();
            item.add("flags", flags, p..p + 1);
            item.add("topology_change", flags & 1 != 0, p..p + 1);
            item.add("port_role", (flags >> 2) & 3, p..p + 1);
            for (name, set) in rapid_flags(flags) {
                item.add(name, set, p..p + 1);
            }
            item.add("master", flags & 0x80 != 0, p..p + 1);
            item.add("mstid", be16(b, p + 1) & 0x0fff, p + 1..p + 3);
            item.add(
                "regional_root_id",
                hex::encode(&b[p + 1..p + 9]),
                p + 1..p + 9,
            );
            item.add("internal_root_path_cost", be32(b, p + 9), p + 9..p + 13);
            item.add("bridge_priority", b[p + 13] & 0xf0, p + 13..p + 14);
            item.add("port_priority", b[p + 14] & 0xf0, p + 14..p + 15);
            item.add("remaining_hops", b[p + 15], p + 15..p + 16);
            let range = p..p + INSTANCE_SIZE;
            let value = item.finish(range.clone(), crate::claims::DEVICE_EFFECT);
            (range, value)
        })
    }

    fn issues(&self) -> Vec<(&'static str, Range<usize>)> {
        let b = self.bytes;
        let mut issues = Vec::new();
        if b.len() >= Bpdu::Configuration.fixed_len() {
            if be16(b, 27) > be16(b, 29) {
                issues.push(("message_age_exceeds_max_age", 27..31));
            }
            let reserved = if self.kind == Some(Bpdu::Configuration) {
                0x7e
            } else {
                0x80
            };
            if b[4] & reserved != 0 {
                issues.push(("bpdu_reserved_flags", 4..5));
            }
        }
        for i in 0..self.count {
            let p = Bpdu::MultipleInstance.fixed_len() + i * INSTANCE_SIZE;
            if (b[p + 13] | b[p + 14]) & 0x0f != 0 {
                issues.push(("msti_reserved_priority_bits", p + 13..p + 15));
            }
        }
        issues
    }
}

fn rapid_flags(flags: u8) -> [(&'static str, bool); 4] {
    [
        ("proposal", flags & 2 != 0),
        ("learning", flags & 0x10 != 0),
        ("forwarding", flags & 0x20 != 0),
        ("agreement", flags & 0x40 != 0),
    ]
}
