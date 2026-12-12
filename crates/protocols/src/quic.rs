//! QUIC invariant long headers and the public packet boundaries of v1 and v2.
//! No protected bits or tokens are interpreted (RFC 8999, 9000 §17 and 9369 §3).
use crate::{
    framing::{admit, bad, be32, over_bound, short},
    json::Json,
    Error, ProbeInput, ProbeResult, ProbeStrength, ProbeTransport, Reader, Result, Short,
};
use pcap_evidence_core::hex;

const V2: u32 = 0x6b33_43cf;
const MAX_PACKETS: usize = 64;
const MAX_VERSIONS: usize = 256;
// RFC 9001 §5.4.2: the 16-byte sample begins four bytes after the
// packet number field starts, regardless of its protected length bits.
const MIN_PROTECTED: usize = 4 + 16;

fn truncated(e: Short) -> Error {
    short("quic_header", e.at.saturating_add(e.need))
}

struct Header<'a> {
    first: u8,
    version: u32,
    destination: &'a [u8],
    source: &'a [u8],
}

fn cid<'a>(r: &mut Reader<'a>, version: u32) -> Result<&'a [u8]> {
    let n = usize::from(r.u8().map_err(truncated)?);
    if matches!(version, 1 | V2) && n > 20 {
        return Err(bad("quic_cid", "connection ID longer than 20 bytes"));
    }
    r.take(n).map_err(truncated)
}

fn header<'a>(r: &mut Reader<'a>) -> Result<Header<'a>> {
    let first = r.u8().map_err(truncated)?;
    if first & 0x80 == 0 {
        return Err(bad("quic", "no long header"));
    }
    let version = be32(r.take(4).map_err(truncated)?, 0);
    if matches!(version, 1 | V2) && first & 0x40 == 0 {
        return Err(bad(
            "quic",
            "fixed bit absent in supported long header profile",
        ));
    }
    Ok(Header {
        first,
        version,
        destination: cid(r, version)?,
        source: cid(r, version)?,
    })
}

fn check_versions(bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return Err(bad("quic_versions", "expected whole supported versions"));
    }
    if bytes.len() / 4 > MAX_VERSIONS {
        return Err(over_bound("quic_versions", MAX_VERSIONS));
    }
    if bytes.chunks_exact(4).any(|v| v == [0; 4]) {
        return Err(bad("quic_versions", "zero is reserved for negotiation"));
    }
    Ok(())
}

pub fn probe(i: &ProbeInput<'_>) -> ProbeResult {
    if i.transport != ProbeTransport::Udp || i.prefix.len() < 7 || i.prefix[0] & 0x80 == 0 {
        return ProbeResult::NoMatch;
    }
    let mut r = Reader::new(i.prefix);
    let Ok(h) = header(&mut r) else {
        return ProbeResult::NoMatch;
    };
    if !matches!(h.version, 0 | 1 | V2) && ![i.source_port, i.destination_port].contains(&443) {
        return ProbeResult::NoMatch;
    }
    // An unsynchronized NTP client can also start with a high bit and four
    // zero bytes. Do not make its exchange ambiguous on that basis alone.
    let examined_bytes = if h.version == 0 {
        if check_versions(r.rest()).is_err() {
            return ProbeResult::NoMatch;
        }
        i.prefix.len()
    } else {
        r.position()
    };
    ProbeResult::Match {
        protocol: "quic",
        strength: ProbeStrength::HeaderStructure,
        examined_bytes,
        reason: "quic_long_header_candidate",
    }
}

fn length(r: &mut Reader<'_>) -> Result<usize> {
    let first = r.u8().map_err(truncated)?;
    let width = 1usize << (first >> 6);
    let mut n = u64::from(first & 0x3f);
    for &byte in r.take(width - 1).map_err(truncated)? {
        n = (n << 8) | u64::from(byte);
    }
    if n > r.remaining() as u64 {
        return Err(short(
            "quic_length",
            r.position()
                .saturating_add(usize::try_from(n).unwrap_or(usize::MAX)),
        ));
    }
    Ok(n as usize)
}

fn packet(r: &mut Reader<'_>, start: usize, h: &Header<'_>) -> Result<Json> {
    let mut fields = vec![
        ("start", Json::int(start)),
        ("version", h.version.into()),
        ("destination_cid", hex::encode(h.destination).into()),
        ("source_cid", hex::encode(h.source).into()),
    ];
    let kind = match h.version {
        0 => {
            if start != 0 {
                return Err(bad(
                    "quic_versions",
                    "expected one negotiation per datagram",
                ));
            }
            check_versions(r.rest())?;
            let mut versions = Vec::new();
            while !r.is_empty() {
                let v = be32(r.take(4).map_err(truncated)?, 0);
                versions.push(v.into());
            }
            fields.push(("supported_versions", Json::array(versions)));
            "version_negotiation"
        }
        1 | V2 => {
            let packet_type = ((h.first >> 4) & 3).wrapping_sub(u8::from(h.version == V2)) & 3;
            if packet_type == 3 {
                if start != 0 || r.remaining() <= 16 {
                    return Err(bad(
                        "quic_retry",
                        "expected one Retry with token and integrity tag",
                    ));
                }
                fields.push(("token_length", Json::int(r.remaining() - 16)));
                fields.push(("integrity_verified", false.into()));
                r.skip(r.remaining()).map_err(truncated)?;
                "retry"
            } else {
                if packet_type == 0 {
                    let token = length(r)?;
                    fields.push(("token_length", Json::int(token)));
                    r.skip(token).map_err(truncated)?;
                }
                let n = length(r)?;
                if n < MIN_PROTECTED {
                    return Err(bad(
                        "quic_length",
                        "packet too short for header protection sample",
                    ));
                }
                fields.push(("protected_start", Json::int(r.position())));
                fields.push(("protected_length", Json::int(n)));
                r.skip(n).map_err(truncated)?;
                ["initial", "zero_rtt", "handshake"][usize::from(packet_type)]
            }
        }
        _ => {
            r.skip(r.remaining()).map_err(truncated)?;
            "unknown_version"
        }
    };
    fields.push(("packet_type", kind.into()));
    fields.push(("end", Json::int(r.position())));
    Ok(Json::object(fields))
}

pub fn decode(bytes: &[u8]) -> Result<Json> {
    admit(bytes)?;
    let mut r = Reader::new(bytes);
    let first = header(&mut r)?;
    let mut packets = vec![packet(&mut r, 0, &first)?];
    while r.rest().first().is_some_and(|byte| byte & 0x80 != 0) {
        if packets.len() >= MAX_PACKETS {
            return Err(over_bound("quic_packets", MAX_PACKETS));
        }
        let start = r.position();
        let next = header(&mut r)?;
        if next.destination != first.destination || next.version != first.version {
            return Err(bad("quic_coalescing", "different destination or version"));
        }
        packets.push(packet(&mut r, start, &next)?);
    }
    Ok(Json::object([
        ("version", first.version.into()),
        ("destination_cid", hex::encode(first.destination).into()),
        ("source_cid", hex::encode(first.source).into()),
        ("header_form", "long_invariant_metadata_only".into()),
        ("packets", Json::array(packets)),
        ("unclassified_tail_length", Json::int(r.remaining())),
        ("packet_protection_removed", false.into()),
        ("http3_decoded", false.into()),
    ]))
}
