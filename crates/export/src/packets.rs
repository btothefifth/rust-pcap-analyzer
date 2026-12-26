//! List some packets of a session. However many it has, only those are read, or those before a
//! time that is looked for.
use crate::{
    bad, edges,
    retrieval::{while_packet, Packet},
    selection::Sessions,
    source::Store,
    Limits,
};
use pcap_evidence_core::{
    hex,
    json::Json as J,
    wire::{decode_transport, ChecksumPolicy, Datagram, Endpoint, Transport},
    Result,
};
use std::{cell::Cell, net::IpAddr, ops::ControlFlow};

const SCHEMA: &str = "pcap-evidence.session-packets.v1";
/// How many packets to read at once on the way to a time.
const AHEAD: usize = 4096;

/// Where a page begins.
#[derive(Clone, Copy, Debug)]
pub enum From {
    /// The place of a packet in its session, counted from 1.
    Packet(u64),
    /// The first packet at this time or later, in the order of the capture. One without a time
    /// does not count.
    Time(i128),
}

#[derive(Clone, Copy, Debug)]
pub struct Page {
    pub from: From,
    /// The most packets that it lists.
    pub count: usize,
    /// How many of the captured bytes of each packet it shows.
    pub data_bytes: usize,
}

impl Default for Page {
    fn default() -> Self {
        Self {
            from: From::Packet(1),
            count: 100,
            data_bytes: 0,
        }
    }
}

fn end(address: IpAddr, port: Option<u16>) -> J {
    J::object([
        ("address", address.to_string().into()),
        ("port", port.map_or(J::Null, J::int)),
    ])
}

/// Both ends of a packet, its transport, and what its header says. The index gives a session only
/// packets that were captured whole. A fragment has no ports of its own.
fn transport(datagram: Option<&Datagram>) -> [(&'static str, J); 7] {
    let (mut ports, mut name, mut length, mut tcp) = ([None; 2], J::Null, None, J::Null);
    let read = datagram.map(|d| decode_transport(d, ChecksumPolicy::Observe));
    let mut carried = |source: Endpoint, destination: Endpoint, bytes: usize| {
        ports = [Some(source.port), Some(destination.port)];
        length = Some(bytes as u32);
    };
    match read {
        Some(Ok(Transport::Tcp(s))) => {
            carried(s.source, s.destination, s.payload.len());
            name = "tcp".into();
            tcp = J::object([
                ("sequence", J::int(s.sequence)),
                ("acknowledgement", J::int(s.acknowledgement)),
                ("flags", J::int(s.flags)),
            ]);
        }
        Some(Ok(Transport::Udp(udp))) => {
            carried(udp.source, udp.destination, udp.payload.len());
            name = "udp".into();
        }
        _ => {}
    }
    // Its ports are first in every SCTP packet, and the index tells sessions apart by them.
    let sctp = datagram.filter(|d| d.protocol == 132 && d.fragment.is_none());
    if let Some([a, b, c, d, ..]) = sctp.map(|d| d.payload.data()) {
        ports = [[a, b], [c, d]].map(|[high, low]| Some(u16::from_be_bytes([*high, *low])));
        name = "sctp".into();
    }
    let [from, to] = ports;
    [
        ("source", datagram.map_or(J::Null, |d| end(d.source, from))),
        (
            "destination",
            datagram.map_or(J::Null, |d| end(d.destination, to)),
        ),
        (
            "ip_protocol",
            datagram.map_or(J::Null, |d| J::int(d.protocol)),
        ),
        (
            "fragment",
            datagram.is_some_and(|d| d.fragment.is_some()).into(),
        ),
        ("transport", name),
        ("payload_bytes", J::opt_int(length)),
        ("tcp", tcp),
    ]
}

fn row(place: u64, packet: &Packet, data_bytes: usize) -> J {
    let time = packet.time.and_then(|time| time.unix_nanos().ok());
    let shown = &packet.data[..packet.data.len().min(data_bytes)];
    let known = [
        ("packet", J::int(place)),
        ("member", packet.member.into()),
        ("frame", J::int(packet.entry.frame)),
        (
            "record_sha256",
            hex::encode(&packet.entry.record_sha256).into(),
        ),
        ("timestamp_ns", J::opt_int(time)),
        ("captured_bytes", J::int(packet.data.len() as u32)),
        ("original_bytes", J::int(packet.original_len)),
        ("data_hex", hex::encode(shown).into()),
    ];
    J::object(
        known
            .into_iter()
            .chain(transport(edges::datagram(packet).as_ref())),
    )
}

/// One page of the packets that the index gives to the only session in `sessions`. These can begin
/// with a later member than the session, if the page does.
pub fn session_packets(
    sessions: Sessions,
    store: &impl Store,
    page: Page,
    limits: &Limits,
) -> Result<J> {
    let [session] = &sessions.ids[..] else {
        return Err(bad("export_sessions"));
    };
    if page.count == 0 || matches!(page.from, From::Packet(0)) {
        return Err(bad("packets_page"));
    }
    let mut left = limits.max_document_bytes;
    let mut rows = Vec::new();
    let mut last = 0;
    let mut failed = Ok(());
    let mut next = None;
    for mut part in sessions.members {
        let (before, count) = part.places(0);
        if count == 0 {
            continue;
        }
        // Whether there is another packet follows from the index. Reading it could fail for a
        // reason that is not on this page.
        if rows.len() == page.count {
            next = Some(last + 1);
            break;
        }
        let mut place = before;
        if let (true, From::Packet(from)) = (rows.is_empty(), page.from) {
            if from <= before {
                return Err(bad("export_members"));
            }
            place += (from - before - 1).min(count);
        }
        let first = place - before;
        // How many of the next packets can be on the page.
        let wanted = Cell::new(match page.from {
            From::Time(_) if rows.is_empty() => AHEAD,
            _ => page.count - rows.len(),
        });
        let member = part.member.number;
        let mut index = part.member.range_index(limits)?;
        let frames =
            |position, most: usize| part.frames(0, first + position, most.min(wanted.get()));
        while_packet(store, member, &mut index, limits, frames, |packet| {
            place += 1;
            if let (true, From::Time(time)) = (rows.is_empty(), page.from) {
                let at = packet.time.and_then(|t| t.unix_nanos().ok());
                if at.is_none_or(|at| at < time) {
                    return ControlFlow::Continue(());
                }
            }
            let row = row(place, packet, page.data_bytes);
            match row.encoded_len_bounded(left) {
                Ok(length) => left = left.saturating_sub(length + 1),
                Err(error) => {
                    failed = Err(error);
                    return ControlFlow::Break(());
                }
            }
            rows.push(row);
            last = place;
            wanted.set(page.count - rows.len());
            if rows.len() < page.count {
                ControlFlow::Continue(())
            } else {
                ControlFlow::Break(())
            }
        })?;
        std::mem::replace(&mut failed, Ok(()))?;
        if rows.len() == page.count && last < before + count {
            next = Some(last + 1);
            break;
        }
    }
    Ok(J::object([
        ("schema", SCHEMA.into()),
        ("verification", "record_verified".into()),
        ("session", session.as_str().into()),
        ("packets", J::array(rows)),
        ("next", J::opt_int(next)),
    ]))
}
