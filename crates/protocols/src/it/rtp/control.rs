//! Strict compound RTCP subset. Validate every packet length and count
//! against its own unpadded body before projecting any receiver statistics.
use super::*;
use crate::framing::shortfall;

const MAX_PACKETS: usize = 32;
const MAX_REPORTS: usize = 128;
const MAX_ENTRIES: usize = 256;

#[derive(Default)]
struct Totals {
    reports: usize,
    entries: usize,
    sender_cname: bool,
}

impl Totals {
    fn include(&mut self, n: usize) -> Result<()> {
        self.entries += n;
        if self.entries > MAX_ENTRIES {
            return Err(over_bound("rtcp_source_entries", MAX_ENTRIES));
        }
        Ok(())
    }
}

struct Chunk {
    start: usize,
    end: usize,
    items: usize,
    cname: bool,
}

enum Mode {
    Probe,
    Decode,
}

enum Body {
    SenderReport,
    ReceiverReport,
    Sources(Vec<Chunk>),
    Goodbye,
    Application,
}

struct Packet {
    start: usize,
    end: usize,
    body_end: usize,
    count: u8,
    body: Body,
}

fn sources(
    b: &[u8],
    mut p: usize,
    count: usize,
    totals: &mut Totals,
    mode: Mode,
) -> Result<Vec<Chunk>> {
    totals.include(count)?;
    let mut chunks = match mode {
        Mode::Probe => None,
        Mode::Decode => Some(Vec::with_capacity(count)),
    };
    for _ in 0..count {
        let start = p;
        p += 4;
        let mut items = 0usize;
        let mut cname = false;
        loop {
            let tag = *b
                .get(p)
                .ok_or_else(|| bad("rtcp_sdes", "missing chunk terminator"))?;
            p += 1;
            if tag == 0 {
                // This padding belongs to the chunk, independent of P.
                let next = p.next_multiple_of(4);
                if next > b.len() || b[p..next].iter().any(|v| *v != 0) {
                    return Err(bad("rtcp_sdes", "invalid chunk alignment"));
                }
                p = next;
                break;
            }
            totals.include(1)?;
            items += 1;
            let n = *b
                .get(p)
                .ok_or_else(|| bad("rtcp_sdes", "missing item length"))?;
            p += 1 + usize::from(n);
            if p > b.len() {
                return Err(bad("rtcp_sdes", "item exceeds SDES packet"));
            }
            cname |= tag == 1 && n != 0;
        }
        totals.sender_cname |= cname && be32(b, start) == be32(b, 4);
        if let Some(chunks) = &mut chunks {
            chunks.push(Chunk {
                start,
                end: p,
                items,
                cname,
            });
        }
    }
    if p != b.len() {
        return Err(bad("rtcp_sdes", "trailing SDES bytes"));
    }
    Ok(chunks.unwrap_or_default())
}

impl Packet {
    fn read(b: &[u8], start: usize, totals: &mut Totals, mode: Mode) -> Result<Self> {
        need(b, start + 4, "rtcp_header")?;
        let flags = b[start];
        let ty = b[start + 1];
        if flags >> 6 != 2 || !(200..=204).contains(&ty) {
            return Err(bad("rtcp_header", "unsupported version or packet type"));
        }
        let padded = flags & 0x20 != 0;
        if start == 0 && (padded || !matches!(ty, 200 | 201)) {
            return Err(bad("rtcp_first", "expected unpadded SR or RR"));
        }
        let count = flags & 31;
        let n = usize::from(count);
        let end = start + 4 * (1 + usize::from(be16(b, start + 2)));
        let base = if ty == 200 { 28 } else { 8 };
        if ty <= 201 && !padded && end != start + base + 24 * n {
            return Err(bad("rtcp_report_length", "unexpected report extent"));
        }
        need(b, end, "rtcp_packet")?;
        let body_end = if padded {
            let pad = usize::from(b[end - 1]);
            if end != b.len() || pad == 0 || pad % 4 != 0 || pad > end - start - 4 {
                return Err(bad("rtcp_padding", "invalid final packet padding"));
            }
            end - pad
        } else {
            end
        };
        let body = match ty {
            200 | 201 => {
                if body_end != start + base + 24 * n {
                    return Err(bad(
                        "rtcp_report_length",
                        "report count disagrees with body",
                    ));
                }
                totals.reports += n;
                if totals.reports > MAX_REPORTS {
                    return Err(over_bound("rtcp_report_blocks", MAX_REPORTS));
                }
                if ty == 200 {
                    Body::SenderReport
                } else {
                    Body::ReceiverReport
                }
            }
            202 => Body::Sources(sources(&b[..body_end], start + 4, n, totals, mode)?),
            203 => {
                totals.include(n)?;
                let p = start + 4 + 4 * n;
                if p > body_end {
                    return Err(bad("rtcp_bye", "missing source"));
                }
                if p < body_end {
                    let next = p + 1 + usize::from(b[p]);
                    if next.next_multiple_of(4) != body_end
                        || b[next..body_end].iter().any(|v| *v != 0)
                    {
                        return Err(bad("rtcp_bye", "invalid reason extent or alignment"));
                    }
                }
                Body::Goodbye
            }
            _ => {
                if body_end < start + 12 || !b[start + 8..start + 12].is_ascii() {
                    return Err(bad("rtcp_app", "missing source or invalid APP name"));
                }
                Body::Application
            }
        };
        Ok(Self {
            start,
            end,
            body_end,
            count,
            body,
        })
    }

    fn json(&self, b: &[u8]) -> Json {
        let p = self.start;
        let mut fields = vec![
            ("start", Json::int(p)),
            ("end", Json::int(self.end)),
            ("body_end", Json::int(self.body_end)),
            ("packet_type", b[p + 1].into()),
            ("length_words_minus_one", be16(b, p + 2).into()),
            ("padding_bytes", Json::int(self.end - self.body_end)),
        ];
        match &self.body {
            Body::SenderReport | Body::ReceiverReport => {
                let sender = matches!(self.body, Body::SenderReport);
                let first = p + if sender { 28 } else { 8 };
                fields.extend([
                    ("kind", if sender { "sr" } else { "rr" }.into()),
                    ("ssrc", be32(b, p + 4).into()),
                    ("report_count", self.count.into()),
                ]);
                if sender {
                    fields.extend([
                        ("ntp_seconds", be32(b, p + 8).into()),
                        ("ntp_fraction", be32(b, p + 12).into()),
                        ("rtp_timestamp", be32(b, p + 16).into()),
                        ("sender_packet_count", be32(b, p + 20).into()),
                        ("sender_octet_count", be32(b, p + 24).into()),
                    ]);
                }
                let reports = (first..self.body_end).step_by(24).map(|i| report(b, i));
                fields.push(("report_blocks", Json::array(reports)));
            }
            Body::Sources(chunks) => {
                let values = chunks.iter().map(|chunk| {
                    Json::object([
                        ("start", Json::int(chunk.start)),
                        ("end", Json::int(chunk.end)),
                        ("source_id", be32(b, chunk.start).into()),
                        ("item_count", Json::int(chunk.items)),
                        ("cname_present", chunk.cname.into()),
                    ])
                });
                fields.push(("kind", "sdes".into()));
                fields.push(("chunks", Json::array(values)));
            }
            Body::Goodbye => {
                let after = p + 4 + 4 * usize::from(self.count);
                let ids = (p + 4..after).step_by(4).map(|i| source(b, i));
                fields.push(("kind", "bye".into()));
                fields.push(("sources", Json::array(ids)));
                if after < self.body_end {
                    fields.push(("reason_length", b[after].into()));
                }
            }
            Body::Application => {
                fields.extend([
                    ("kind", "app".into()),
                    ("subtype", self.count.into()),
                    ("source_id", be32(b, p + 4).into()),
                    ("data_length", Json::int(self.body_end - p - 12)),
                ]);
            }
        }
        Json::Object(fields)
    }
}

fn report(b: &[u8], p: usize) -> Json {
    // Sign-extend only the low three bytes. The previous octet is fraction lost.
    let lost = i32::from_be_bytes([b[p + 5], b[p + 6], b[p + 7], 0]) >> 8;
    Json::object([
        ("start", Json::int(p)),
        ("end", Json::int(p + 24)),
        ("source_ssrc", be32(b, p).into()),
        ("fraction_lost", b[p + 4].into()),
        ("cumulative_packets_lost", Json::int(i64::from(lost))),
        ("extended_highest_sequence", be32(b, p + 8).into()),
        ("interarrival_jitter", be32(b, p + 12).into()),
        ("last_sr", be32(b, p + 16).into()),
        ("delay_since_last_sr", be32(b, p + 20).into()),
    ])
}

/// The first complete SDES packet with a matching CNAME is sufficient for selection.
/// The datagram decoder will also validate every trailing packet.
pub(super) fn probe(b: &[u8]) -> Result<usize> {
    let mut totals = Totals::default();
    let mut p = 0;
    for _ in 0..MAX_PACKETS {
        p = Packet::read(b, p, &mut totals, Mode::Probe)?.end;
        if totals.sender_cname {
            return Ok(p);
        }
        if p == b.len() {
            return Err(shortfall("rtcp_sdes", p + 4));
        }
    }
    Err(over_bound("rtcp_packets", MAX_PACKETS))
}

pub(super) fn decode(b: &[u8]) -> Result<Frame> {
    let mut totals = Totals::default();
    let mut packets = Vec::new();
    let mut p = 0;
    while p < b.len() {
        if packets.len() == MAX_PACKETS {
            return Err(over_bound("rtcp_packets", MAX_PACKETS));
        }
        let packet = Packet::read(b, p, &mut totals, Mode::Decode)?;
        p = packet.end;
        packets.push(packet);
    }
    if !totals.sender_cname {
        return Err(bad("rtcp_cname", "missing SDES CNAME for first reporter"));
    }
    let mut d = Frame::new(b.len())
        .num("version", 2u8, 0, 1)
        .text("packet_kind", "rtcp", 0, 2)
        .num("ssrc", be32(b, 4), 4, 8)
        .num("rtcp_packet_count", packets.len() as u64, 0, b.len())
        .num("rtcp_report_block_count", totals.reports as u64, 0, b.len());
    let values = Json::array(packets.iter().map(|packet| packet.json(b)));
    add(&mut d, "rtcp_packets", values, 0, b.len());
    d.support = "implemented-partial";
    d.issues
        .push("structural_rtcp_candidate_unverified_reports");
    d.issues
        .push("rtcp_sdes_text_and_application_data_withheld");
    Ok(d)
}

#[test]
fn sdes_probe_checks_the_whole_packet_after_matching_cname() {
    // RR from source 7, then its CNAME and a second, empty SDES chunk.
    let mut b = pcap_evidence_testkit::hex::decode(
        "80c9 0001 00000007 82ca 0004 00000007 01016100 00000008 00000000",
    );
    for end in 20..b.len() {
        assert_eq!(probe(&b[..end]).unwrap_err().code, ErrorCode::Truncated);
        assert_eq!(decode(&b[..end]).unwrap_err().code, ErrorCode::Truncated);
    }
    assert_eq!(probe(&b).unwrap(), b.len());
    assert!(decode(&b).is_ok());
    *b.last_mut().unwrap() = 1;
    assert_eq!(probe(&b).unwrap_err().field, "rtcp_sdes");
    assert_eq!(decode(&b).unwrap_err().field, "rtcp_sdes");
}
