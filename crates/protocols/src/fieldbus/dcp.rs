//! PROFINET Discovery and basic Configuration Protocol, selected layouts.
//! The framed subset and depth view share service selection and block bounds.
use super::item::Item;
use crate::{
    depth::{Limits, Report, Status},
    framing::{bad, be16, be32, need, over_bound, service::add, Frame},
    report::digest,
};
use pcap_evidence_core::{hex, json::Json, Error, Result};
use std::{net::Ipv4Addr, ops::RangeInclusive};

pub(super) const FRAME_IDS: RangeInclusive<u16> = 0xfefc..=0xfeff;
const MAX_BLOCKS: usize = 128;

#[derive(Clone, Copy, Eq, PartialEq)]
enum Service {
    Hello,
    Get,
    Set,
    Identify,
    GetResponse,
    SetResponse,
    IdentifyResponse,
    UnsupportedResponse,
    Unknown,
}

impl Service {
    fn select(id: u16, service: u8, kind: u8) -> Self {
        match (id, service, kind) {
            (0xfefc, 6, 0) => Self::Hello,
            (0xfefd, 3, 0) => Self::Get,
            (0xfefd, 4, 0) => Self::Set,
            (0xfefe, 5, 0) => Self::Identify,
            (0xfefd, 3, 1) => Self::GetResponse,
            (0xfefd, 4, 1) => Self::SetResponse,
            (0xfeff, 5, 1) => Self::IdentifyResponse,
            (0xfefd, 3 | 4, 5) | (0xfeff, 5, 5) => Self::UnsupportedResponse,
            _ => Self::Unknown,
        }
    }

    fn issue(self) -> Option<&'static str> {
        match self {
            Self::Unknown => Some("dcp_frame_service_outside_subset"),
            Self::UnsupportedResponse => Some("dcp_service_not_supported_response"),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Layout {
    Selector,
    All,
    Filter,
    Information,
    Qualified,
    Response,
    Opaque,
}

struct Block<'a> {
    start: usize,
    end: usize,
    option: u8,
    suboption: u8,
    layout: Layout,
    data: &'a [u8],
    nonzero_pad: bool,
}

impl<'a> Block<'a> {
    fn read(b: &'a [u8], start: usize, service: Service) -> Result<Self> {
        // Get requests carry pairs only. Do not use the next selector as a length.
        let selector = service == Service::Get;
        let header = if selector { 2 } else { 4 };
        if b.len() - start < header {
            return Err(bad("dcp_block", "incomplete selector or block header"));
        }
        let (option, suboption) = (b[start], b[start + 1]);
        let length = if selector {
            0
        } else {
            usize::from(be16(b, start + 2))
        };
        let end = start + header + length;
        let padded = end + length % 2;
        if padded > b.len() {
            return Err(bad(
                "dcp_block",
                "block or alignment exceeds DCP data length",
            ));
        }
        let layout = match (service, option, suboption) {
            (Service::Get, _, _) => Layout::Selector,
            (Service::Identify, 255, 255) => Layout::All,
            (Service::Identify, 2, 2 | 6) => Layout::Filter,
            (Service::GetResponse | Service::SetResponse, 5, 4) => Layout::Response,
            (Service::Set, 1, 2) | (Service::Set, 2, 2) | (Service::Set, 5, 1..=3 | 5 | 6) => {
                Layout::Qualified
            }
            (Service::Hello | Service::GetResponse | Service::IdentifyResponse, 1, 1 | 2)
            | (Service::Hello | Service::GetResponse | Service::IdentifyResponse, 2, 1..=8)
            | (Service::Hello | Service::GetResponse | Service::IdentifyResponse, 6, 1) => {
                Layout::Information
            }
            _ => Layout::Opaque,
        };
        let data = &b[start + header..end];
        let valid = match layout {
            Layout::All => data.is_empty(),
            Layout::Response => data.len() == 3,
            Layout::Qualified | Layout::Information => match (option, suboption) {
                (1, 1) => data.len() == 8,
                (1, 2) => data.len() == 14,
                (2, 3 | 8) => data.len() == 6,
                (2, 4 | 7) | (5, 3) | (6, 1) => data.len() == 4,
                (2, 5) => data.len() >= 2 && data.len() % 2 == 0,
                (5, _) => data.len() == 2,
                _ => data.len() >= 2,
            },
            _ => true,
        };
        if !valid {
            return Err(bad(
                "dcp_block_length",
                "unexpected width for selected block",
            ));
        }
        Ok(Self {
            start,
            end,
            option,
            suboption,
            layout,
            data,
            nonzero_pad: padded != end && b[end] != 0,
        })
    }

    fn name(&self) -> Option<&'static str> {
        Some(match (self.option, self.suboption) {
            (1, 1) => "mac_address",
            (1, 2) => "ip_parameters",
            (2, 1) => "device_vendor",
            (2, 2) => "name_of_station",
            (2, 3) => "device_id",
            (2, 4) => "device_role",
            (2, 5) => "device_options",
            (2, 6) => "alias_name",
            (2, 7) => "device_instance",
            (2, 8) => "oem_device_id",
            (5, 1) => "start_transaction",
            (5, 2) => "end_transaction",
            (5, 3) => "signal",
            (5, 4) => "response",
            (5, 5) => "factory_reset",
            (5, 6) => "reset_to_factory",
            (6, 1) => "device_initiative",
            (255, 255) => "all",
            _ => return None,
        })
    }

    fn json(&self) -> Json {
        let p = self.start;
        let mut item = Item::default();
        item.add("option", self.option, p..p + 1);
        item.add("suboption", self.suboption, p + 1..p + 2);
        if let Some(name) = self.name() {
            item.add("name", name, p..p + 2);
        }
        if self.layout != Layout::Selector {
            item.add("block_length", self.data.len() as u16, p + 2..p + 4);
        }
        let at = p + 4;
        match self.layout {
            Layout::Selector | Layout::All | Layout::Opaque => {}
            Layout::Response => {
                item.add("response_option", self.data[0], at..at + 1);
                item.add("response_suboption", self.data[1], at + 1..at + 2);
                item.add("block_error", self.data[2], at + 2..at + 3);
            }
            Layout::Filter => self.values(&mut item, at, self.data),
            Layout::Qualified | Layout::Information => {
                let field = if self.layout == Layout::Qualified {
                    "block_qualifier"
                } else {
                    "block_info"
                };
                item.add(field, be16(self.data, 0), at..at + 2);
                self.values(&mut item, at + 2, &self.data[2..]);
            }
        }
        item.finish(p..self.end, crate::claims::DEVICE_EFFECT)
    }

    fn values(&self, item: &mut Item, at: usize, value: &[u8]) {
        match (self.option, self.suboption) {
            (1, 1) => item.add("mac_hex", hex::encode(value), at..self.end),
            (1, 2) => {
                for (i, name) in ["ip_address", "subnet", "gateway"].into_iter().enumerate() {
                    let p = at + 4 * i;
                    item.add(
                        name,
                        Ipv4Addr::from(be32(value, 4 * i)).to_string(),
                        p..p + 4,
                    );
                }
            }
            (2, 1 | 2 | 6) if !value.is_empty() => {
                let name = match self.suboption {
                    1 => "device_vendor_sha256",
                    2 => "station_name_sha256",
                    _ => "alias_name_sha256",
                };
                item.add(name, digest(value), at..self.end);
            }
            (2, 3) => {
                item.add("vendor_id", be16(value, 0), at..at + 2);
                item.add("device_id", be16(value, 2), at + 2..at + 4);
            }
            (2, 4) => item.add("device_role", value[0], at..at + 1),
            (2, 5) if !value.is_empty() => item.add(
                "device_option_count",
                Json::int(value.len() / 2),
                at..self.end,
            ),
            (2, 7) => item.add("device_instance", be16(value, 0), at..self.end),
            (2, 8) => {
                item.add("oem_vendor_id", be16(value, 0), at..at + 2);
                item.add("oem_device_id", be16(value, 2), at + 2..at + 4);
            }
            (5, 3) => item.add("signal_value", be16(value, 0), at..self.end),
            (6, 1) => item.add("device_initiative", be16(value, 0), at..self.end),
            _ => {}
        }
    }
}

struct Message<'a> {
    id: u16,
    service_id: u8,
    service_type: u8,
    service: Service,
    xid: u32,
    delay: u16,
    length: u16,
    blocks: Vec<Block<'a>>,
}

impl<'a> Message<'a> {
    fn read(b: &'a [u8], limit: usize) -> Result<Self> {
        need(b, 12, "dcp_header")?;
        let id = be16(b, 0);
        let length = be16(b, 10);
        let end = 12 + usize::from(length);
        need(b, end, "dcp_data")?;
        let service = Service::select(id, b[2], b[3]);
        let mut blocks = Vec::new();
        if service.issue().is_none() {
            let mut at = 12;
            while at < end {
                if blocks.len() >= limit {
                    return Err(Error::limit("dcp_blocks"));
                }
                if blocks.len() >= MAX_BLOCKS {
                    return Err(over_bound("dcp_blocks", MAX_BLOCKS));
                }
                let block = Block::read(&b[..end], at, service)?;
                at = block.end + block.data.len() % 2;
                blocks.push(block);
            }
        }
        Ok(Self {
            id,
            service_id: b[2],
            service_type: b[3],
            service,
            xid: be32(b, 4),
            delay: be16(b, 8),
            length,
            blocks,
        })
    }

    fn end(&self) -> usize {
        12 + usize::from(self.length)
    }
}

pub(super) fn frame(b: &[u8]) -> Result<Frame> {
    let d = Message::read(b, usize::MAX)?;
    let mut frame = Frame::new(d.end())
        .num("frame_id", d.id, 0, 2)
        .num("dcp_service_id", d.service_id, 2, 3)
        .num("dcp_service_type", d.service_type, 3, 4)
        .num("transaction_id", d.xid, 4, 8)
        .num("dcp_data_length", d.length, 10, 12);
    if let Some(name) = match d.service_id {
        3 => Some("get"),
        4 => Some("set"),
        5 => Some("identify"),
        6 => Some("hello"),
        _ => None,
    } {
        frame = frame.text("dcp_service_name", name, 2, 3);
    }
    if let Some(issue) = d.service.issue() {
        frame.issues.push(issue);
        return Ok(frame);
    }
    if d.service == Service::Identify {
        frame = frame.num("response_delay", d.delay, 8, 10);
    } else if d.delay != 0 {
        frame.issues.push("dcp_nonzero_reserved_word");
    }
    if d.blocks.is_empty() {
        frame.issues.push("dcp_empty_service_data");
        return Ok(frame);
    }
    if d.blocks.iter().any(|block| block.nonzero_pad) {
        frame.issues.push("nonzero_dcp_alignment");
    }
    if d.blocks
        .iter()
        .any(|block| block.layout == Layout::Opaque || block.name().is_none())
    {
        frame.issues.push("dcp_option_outside_subset");
    }
    if d.blocks
        .iter()
        .any(|block| block.layout != Layout::Opaque && block.name().is_some())
    {
        frame.support = "implemented-partial";
    }
    let (count, records) = if d.service == Service::Get {
        ("dcp_selector_count", "dcp_selectors")
    } else {
        ("dcp_block_count", "dcp_blocks")
    };
    frame = frame.num(count, d.blocks.len() as u64, 12, d.end());
    add(
        &mut frame,
        records,
        Json::array(d.blocks.iter().map(Block::json)),
        12,
        d.end(),
    );
    Ok(frame)
}

pub(super) fn depth(b: &[u8], r: &mut Report, limits: &Limits) -> Result<()> {
    let d = Message::read(b, limits.elements)?;
    r.u("dcp_service_id", u64::from(d.service_id), 2..3)?;
    r.u("dcp_service_type", u64::from(d.service_type), 3..4)?;
    r.u("transaction_id", u64::from(d.xid), 4..8)?;
    if d.service == Service::Identify {
        r.u("response_delay", u64::from(d.delay), 8..10)?;
    } else if d.delay != 0 {
        r.note(Status::Ambiguous, "dcp_nonzero_reserved_word", 8, 10)?;
    }
    r.u("dcp_data_length", u64::from(d.length), 10..12)?;
    if let Some(issue) = d.service.issue() {
        r.note(Status::Unsupported, issue, 0, 4)?;
    } else if d.blocks.is_empty() {
        r.note(Status::Incomplete, "dcp_empty_service_data", 10, 12)?;
    }
    for (i, block) in d.blocks.iter().enumerate() {
        if block.layout == Layout::Opaque || block.name().is_none() {
            r.note(
                Status::Unsupported,
                "dcp_option_outside_subset",
                block.start,
                block.start + 2,
            )?;
        }
        if block.nonzero_pad {
            r.note(
                Status::Ambiguous,
                "nonzero_dcp_alignment",
                block.end,
                block.end + 1,
            )?;
        }
        let label = if block.layout == Layout::Selector {
            "dcp_selector"
        } else {
            "dcp_block"
        };
        r.add(
            format!("{label}[{}]", i + 1),
            block.json(),
            block.start..block.end,
            "dcp_block_not_device_configuration_proof",
        )?;
    }
    if d.end() < b.len() {
        r.note(
            Status::Unsupported,
            "ethernet_tail_outside_dcp",
            d.end(),
            b.len(),
        )?;
    }
    Ok(())
}
