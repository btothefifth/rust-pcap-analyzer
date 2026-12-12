use crate::framing::*;
use pcap_evidence_core::Result;

pub fn bgp(b: &[u8]) -> Result<Frame> {
    crate::framing::admit(b)?;
    need(b, 19, "bgp_header")?;
    if b[..16] != [255; 16] {
        return Err(bad("bgp_marker", "invalid marker"));
    }
    let n = usize::from(be16(b, 16));
    if !(19..=65535).contains(&n) {
        return Err(bad("bgp_length", "length outside BGP header range"));
    }
    need(b, n, "bgp_message")?;
    let mut d =
        Frame::new(n)
            .num("message_type", b[18], 18, 19)
            .num("message_length", n as u64, 16, 18);
    // The common header owns stream boundaries. Complete message bodies must
    // reach the source-bound deep producer even when their grammar is invalid:
    // otherwise one rejected body erases coalesced successors in Stream::drain.
    // Metadata below is optional and bounded by this message, never a successor.
    let b = &b[..n];
    match b[18] {
        1 => {
            if n >= 29 {
                d = d
                    .num("version", b[19], 19, 20)
                    .num("autonomous_system_16", be16(b, 20), 20, 22)
                    .num("hold_time", be16(b, 22), 22, 24)
                    .num("identifier", be32(b, 24), 24, 28);
            }
            d.issues.push("open_body_requires_source_bound_validation");
        }
        2 => {
            if n >= 23 {
                let withdrawn = usize::from(be16(b, 19));
                d = d.num("withdrawn_bytes", withdrawn as u64, 19, 21);
                let at = 21 + withdrawn;
                if at + 2 <= n {
                    let end = at + 2 + usize::from(be16(b, at));
                    if end <= n {
                        if let Some(count) = bgp_attribute_count(b, at + 2, end) {
                            d = d.num("attribute_count", count, at + 2, end);
                        }
                    }
                }
            }
            // NLRI may carry ADD-PATH identifiers and malformed attributes may
            // have RFC 7606 dispositions. The stateless framer selects neither.
            d.issues.push("path_attribute_semantics_opaque");
        }
        3 => {
            if n >= 21 {
                d = d
                    .num("error_code", b[19], 19, 20)
                    .num("error_subcode", b[20], 20, 21);
            }
            d.issues
                .push("notification_body_requires_source_bound_validation");
        }
        4 => {
            if n != 19 {
                d.issues
                    .push("keepalive_body_requires_source_bound_validation");
            }
        }
        5 => {
            if n >= 23 {
                d = d.num("afi", be16(b, 19), 19, 21).num("safi", b[22], 22, 23);
            }
            d.issues
                .push("route_refresh_body_requires_source_bound_validation");
        }
        _ => return Err(bad("bgp_type", "unsupported BGP message type")),
    }
    Ok(d)
}

// Preserve the existing count only for a completely bounded attribute block.
// Failure supplies no count; it cannot reject the complete outer BGP message.
fn bgp_attribute_count(b: &[u8], mut p: usize, end: usize) -> Option<u64> {
    let mut count = 0u64;
    while p < end {
        if count >= 256 || p + 3 > end {
            return None;
        }
        let extended = b[p] & 0x10 != 0;
        let head = if extended { 4 } else { 3 };
        if p + head > end {
            return None;
        }
        let length = if extended {
            usize::from(be16(b, p + 2))
        } else {
            usize::from(b[p + 2])
        };
        p += head;
        if p + length > end {
            return None;
        }
        p += length;
        count += 1;
    }
    Some(count)
}

mod netflow;
pub use netflow::{flow_probe, ipfix, netflow};

mod snmp;
pub use snmp::{decode as snmp, snmp_probe};

fn line(b: &[u8]) -> Result<(&[u8], usize)> {
    let end = b
        .windows(2)
        .position(|p| p == b"\r\n")
        .ok_or_else(|| short("text_line", b.len() + 1))?;
    if end > 8192 {
        return Err(over_bound("text_line", 8192));
    }
    let s = &b[..end];
    if s.iter().any(|v| !matches!(*v, 0x20..=0x7e | b'\t')) {
        return Err(bad("text_line", "non-ASCII or control character"));
    }
    Ok((s, end + 2))
}
/// The line-oriented text protocols framed by [`text_protocol`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TextProtocol {
    Ftp,
    Pop3,
    Imap,
}
pub fn text_protocol(p: TextProtocol, b: &[u8]) -> Result<Frame> {
    crate::framing::admit(b)?;
    let (s, n) = line(b)?;
    if s.first().is_some_and(u8::is_ascii_whitespace) {
        return Err(bad(
            "text_line",
            "leading whitespace is outside this subset",
        ));
    }
    let words: Vec<_> = s
        .split(|v| *v == b' ')
        .filter(|w| !w.is_empty())
        .take(3)
        .collect();
    if words.is_empty() {
        return Err(bad("text_command", "empty line"));
    }
    let keyword = |x: &[u8]| String::from_utf8_lossy(x).to_ascii_uppercase();
    let mut d = Frame::new(n);
    match p {
        TextProtocol::Ftp => {
            let token = keyword(words[0]);
            if words[0].len() >= 3
                && words[0][..3].iter().all(u8::is_ascii_digit)
                && words[0].get(3).is_none_or(|v| *v == b'-')
            {
                d = d.text("reply_code", String::from_utf8_lossy(&words[0][..3]), 0, 3);
                if words[0].get(3) == Some(&b'-') {
                    d.issues
                        .push("multiline_reply_continuation_not_reassembled");
                }
            } else if [
                "USER", "PASS", "ACCT", "CWD", "CDUP", "SMNT", "QUIT", "REIN", "PORT", "PASV",
                "TYPE", "STRU", "MODE", "RETR", "STOR", "STOU", "APPE", "ALLO", "REST", "RNFR",
                "RNTO", "ABOR", "DELE", "RMD", "MKD", "PWD", "LIST", "NLST", "SITE", "SYST",
                "STAT", "HELP", "NOOP", "FEAT", "AUTH", "PBSZ", "PROT", "EPRT", "EPSV", "SIZE",
                "MDTM",
            ]
            .contains(&token.as_str())
            {
                d = d.text("command", token, 0, words[0].len());
            } else {
                return Err(bad("ftp", "unknown command/reply prefix"));
            }
        }
        TextProtocol::Pop3 => {
            let t = keyword(words[0]);
            if ["+OK", "-ERR"].contains(&t.as_str()) {
                d = d.text("response", t, 0, words[0].len());
            } else if [
                "USER", "PASS", "STAT", "LIST", "RETR", "DELE", "NOOP", "RSET", "QUIT", "TOP",
                "UIDL", "APOP", "AUTH", "CAPA", "STLS",
            ]
            .contains(&t.as_str())
            {
                d = d.text("command", t, 0, words[0].len());
            } else {
                return Err(bad("pop3", "unknown command/reply"));
            }
        }
        TextProtocol::Imap => {
            if words.len() < 2 || words[0].len() > 64 {
                return Err(bad("imap", "missing tag/verb"));
            }
            let numeric = words[0] == b"*" && words[1].iter().all(u8::is_ascii_digit);
            let index = if numeric { 2 } else { 1 };
            let token = words
                .get(index)
                .ok_or_else(|| bad("imap", "missing reply verb"))?;
            let verb = keyword(token);
            if numeric && !["EXISTS", "RECENT", "EXPUNGE", "FETCH"].contains(&verb.as_str()) {
                return Err(bad("imap", "unsupported numeric reply"));
            }
            if ![
                "CAPABILITY",
                "NOOP",
                "LOGOUT",
                "STARTTLS",
                "AUTHENTICATE",
                "LOGIN",
                "SELECT",
                "EXAMINE",
                "CREATE",
                "DELETE",
                "RENAME",
                "SUBSCRIBE",
                "UNSUBSCRIBE",
                "LIST",
                "LSUB",
                "STATUS",
                "APPEND",
                "CHECK",
                "CLOSE",
                "UNSELECT",
                "EXPUNGE",
                "SEARCH",
                "FETCH",
                "STORE",
                "COPY",
                "MOVE",
                "UID",
                "ENABLE",
                "IDLE",
                "OK",
                "NO",
                "BAD",
                "BYE",
                "PREAUTH",
                "FLAGS",
                "EXISTS",
                "RECENT",
            ]
            .contains(&verb.as_str())
            {
                return Err(bad("imap", "unsupported command/reply"));
            }
            let mut start = 0;
            for word in words.iter().take(index) {
                start += word.len();
                start += s[start..].iter().take_while(|v| **v == b' ').count();
            }
            d = d.text("verb", verb, start, start + token.len());
            d.issues.push("literal_and_multiline_data_not_reassembled");
        }
    }
    d.issues.push("arguments_and_credentials_not_exported");
    Ok(d)
}

mod tftp;
pub use tftp::tftp;

pub fn telnet(b: &[u8]) -> Result<Frame> {
    crate::framing::admit(b)?;
    need(b, 2, "telnet_iac")?;
    if b[0] != 255 {
        return Err(bad("telnet", "no IAC framing evidence"));
    }
    let n = match b[1] {
        255 => 2,
        251..=254 => {
            need(b, 3, "telnet_option")?;
            3
        }
        250 => {
            need(b, 3, "telnet_subnegotiation")?;
            let mut p = 3;
            loop {
                need(b, p + 1, "telnet_subnegotiation")?;
                if b[p] == 255 {
                    need(b, p + 2, "telnet_subnegotiation")?;
                    if b[p + 1] == 240 {
                        break p + 2;
                    }
                    if b[p + 1] != 255 {
                        return Err(bad("telnet_subnegotiation", "unescaped IAC without SE"));
                    }
                    p += 2;
                } else {
                    p += 1;
                }
            }
        }
        240..=249 => 2,
        _ => return Err(bad("telnet_iac", "unsupported command")),
    };
    let mut d = Frame::new(n).num("iac_command", b[1], 1, 2);
    if n >= 3 {
        d = d.num("option", b[2], 2, 3);
    }
    if b[1] == 250 {
        d = d.num("iac_end", b[n - 1], n - 1, n);
        if b[2] == 31 {
            return naws(d, b);
        }
    }
    Ok(d)
}

// RFC 1073. The framer has checked IAC escaping. Keep each dimension's
// original span even if a literal ff takes two wire octets.
fn naws(mut frame: Frame, b: &[u8]) -> Result<Frame> {
    let end = frame.consumed - 2;
    let mut at = 3;
    let mut values = [(0u16, 0, 0); 2];
    for (value, start, stop) in &mut values {
        *start = at;
        for _ in 0..2 {
            if at >= end {
                frame.issues.push("telnet_naws_length_mismatch");
                return Ok(frame);
            }
            *value = (*value << 8) | u16::from(b[at]);
            at += if b[at] == 255 { 2 } else { 1 };
        }
        *stop = at;
    }
    if at != end {
        frame.issues.push("telnet_naws_length_mismatch");
        return Ok(frame);
    }
    for (name, (value, start, stop)) in ["window_width", "window_height"].into_iter().zip(values) {
        frame = frame.num(name, value, start, stop);
    }
    frame.support = "implemented-partial";
    Ok(frame)
}

mod sip;
pub use sip::{sip, sip_datagram, sip_probe, sip_signature};

mod rtp;
pub use rtp::{decode as rtp, rtp_datagram_probe, rtp_probe};

pub fn pptp(b: &[u8]) -> Result<Frame> {
    crate::framing::admit(b)?;
    need(b, 12, "pptp")?;
    let n = usize::from(be16(b, 0));
    if n < 12 || be16(b, 2) != 1 || be32(b, 4) != 0x1a2b3c4d || be16(b, 10) != 0 {
        return Err(bad("pptp", "invalid control header"));
    }
    need(b, n, "pptp_message")?;
    let ty = be16(b, 8);
    if !(1..=15).contains(&ty) {
        return Err(bad("pptp_type", "unknown control message"));
    }
    let mut d = Frame::new(n)
        .num("control_type", ty, 8, 10)
        .num("message_length", n as u64, 0, 2)
        .num("message_type", be16(b, 2), 2, 4)
        .num("magic_cookie", be32(b, 4), 4, 8);
    match (ty, n) {
        (5, 16) | (6, 20) => {
            d = d.num("echo_identifier", be32(b, 12), 12, 16);
            if ty == 6 {
                d = d
                    .num("result_code", b[16], 16, 17)
                    .num("error_code", b[17], 17, 18)
                    .num("echo_reserved", be16(b, 18), 18, 20);
                if be16(b, 18) != 0 || !matches!((b[16], b[17]), (1, 0) | (2, 1..=6)) {
                    d.issues.push("pptp_echo_reply_fields_inconsistent");
                    return Ok(d);
                }
            }
            d.support = "implemented-partial";
        }
        (5 | 6, _) => d.issues.push("pptp_echo_length_mismatch"),
        _ => d.issues.push("pptp_control_body_opaque"),
    }
    Ok(d)
}
