//! SNMP service fields over the common definite BER envelope. Only a
//! visibly plaintext scoped PDU may enter the v3 service parser.
//! See docs/product/SNMP_FIELDS.md for the supported grammar and omissions.
mod bindings;
mod probe;
mod wire;

pub use probe::snmp_probe;

use crate::{
    ber::{self, Element},
    framing::{
        admit,
        service::{add, n},
        Frame,
    },
};
use pcap_evidence_core::{depth::bad, Result};
use wire::{bounded, expect, integer, ipv4, oid, unsigned};

const MAX_INTEGER: i64 = i32::MAX as i64;
const ERRORS: [&str; 19] = [
    "noError",
    "tooBig",
    "noSuchName",
    "badValue",
    "readOnly",
    "genErr",
    "noAccess",
    "wrongType",
    "wrongLength",
    "wrongEncoding",
    "wrongValue",
    "noCreation",
    "inconsistentValue",
    "resourceUnavailable",
    "commitFailed",
    "undoFailed",
    "authorizationError",
    "notWritable",
    "inconsistentName",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Version {
    V1,
    V2c,
    V3,
}

fn number(d: &mut Frame, name: &'static str, e: &Element, value: u64) {
    n(d, name, value, e.content.start, e.end);
}
fn text(d: &mut Frame, name: &'static str, e: &Element, value: String) {
    add(d, name, value.into(), e.content.start, e.end);
}
fn octet_length(d: &mut Frame, name: &'static str, e: &Element) -> Result<()> {
    expect(e, 4, name)?;
    // Include the BER header so even an empty string has a source range.
    n(d, name, e.content.len() as u64, e.header.start, e.end);
    Ok(())
}

/// Decode one SNMP BER envelope. Encrypted scoped data, security parameters,
/// context names and community bytes are never offered to the value reader.
pub fn decode(b: &[u8]) -> Result<Frame> {
    admit(b)?;
    let tree = ber::envelope(b)?;
    expect(&tree, 0x30, "snmp_message")?;
    let [version, rest @ ..] = tree.children.as_slice() else {
        return Err(bad("snmp_message", tree.content.start, "missing version"));
    };
    let code = integer(b, version)?;
    let v = match code {
        0 => Version::V1,
        1 => Version::V2c,
        3 => Version::V3,
        _ => {
            return Err(bad(
                "snmp_version",
                version.content.start,
                "unsupported SNMP version",
            ))
        }
    };
    let mut d = Frame::new(tree.end).num("version", code as u64, version.header.start, version.end);
    let (pdu, reportable) = match (v, rest) {
        (Version::V1 | Version::V2c, [community, pdu]) => {
            octet_length(&mut d, "community_length", community)?;
            d.issues.push("snmp_community_withheld");
            (pdu, None)
        }
        (Version::V3, [header, security, data]) => {
            let flags = v3_header(&mut d, b, header)?;
            octet_length(&mut d, "security_parameters_length", security)?;
            d.issues
                .push("snmpv3_security_parameters_opaque_unverified");
            if flags & 2 != 0 {
                octet_length(&mut d, "encrypted_pdu_length", data)?;
                d.issues.push("snmpv3_encrypted_scoped_pdu_opaque");
                return Ok(d);
            }
            expect(data, 0x30, "snmp_scoped_pdu")?;
            let [engine, name, pdu] = data.children.as_slice() else {
                return Err(bad(
                    "snmp_scoped_pdu",
                    data.content.start,
                    "expected context and PDU",
                ));
            };
            octet_length(&mut d, "context_engine_id_length", engine)?;
            octet_length(&mut d, "context_name_length", name)?;
            (pdu, Some(flags & 4 != 0))
        }
        _ => {
            return Err(bad(
                "snmp_message",
                tree.content.start,
                "invalid message envelope",
            ))
        }
    };
    let tag = pdu.identifier;
    let (kind, role, confirmed) = match tag {
        0xa0 => ("get_request", "request", true),
        0xa1 => ("get_next_request", "request", true),
        0xa2 => ("response", "response", false),
        0xa3 => ("set_request", "request", true),
        0xa4 if v == Version::V1 => ("trap_v1", "notification", false),
        0xa5 if v != Version::V1 => ("get_bulk_request", "request", true),
        0xa6 if v != Version::V1 => ("inform_request", "notification", true),
        0xa7 if v != Version::V1 => ("trap_v2", "notification", false),
        0xa8 if v != Version::V1 => {
            if v == Version::V2c {
                d.issues.push("snmpv2c_report_semantics_unspecified");
            }
            ("report", "report", false)
        }
        _ => {
            return Err(bad(
                "snmp_pdu",
                pdu.header.start,
                "PDU tag outside version subset",
            ))
        }
    };
    let at = pdu.header.start;
    d = d
        .num("pdu_tag", tag, at, pdu.content.start)
        .text("pdu_type", kind, at, at + 1)
        .text("pdu_role", role, at, at + 1)
        .num("confirmed_class", u8::from(confirmed), at, at + 1);
    if reportable.is_some_and(|flag| flag != confirmed) {
        d.issues.push("snmpv3_reportable_class_mismatch");
    }
    let list = if tag == 0xa4 {
        trap(&mut d, b, pdu)?
    } else {
        standard(&mut d, b, pdu, v)?
    };
    bindings::project(&mut d, b, list, v, tag)?;
    d.support = "implemented-partial";
    Ok(d)
}

fn v3_header(d: &mut Frame, b: &[u8], header: &Element) -> Result<u8> {
    expect(header, 0x30, "snmpv3_header")?;
    let [id, size, flags, model] = header.children.as_slice() else {
        return Err(bad(
            "snmpv3_header",
            header.content.start,
            "expected four HeaderData fields",
        ));
    };
    number(
        d,
        "message_id",
        id,
        bounded(b, id, "snmpv3_message_id", 0, MAX_INTEGER)?,
    );
    number(
        d,
        "message_max_size",
        size,
        bounded(b, size, "snmpv3_message_max_size", 484, MAX_INTEGER)?,
    );
    expect(flags, 4, "snmpv3_flags")?;
    let [bits] = b[flags.content.clone()] else {
        return Err(bad(
            "snmpv3_flags",
            flags.content.start,
            "expected one flags octet",
        ));
    };
    if bits & 3 == 2 {
        return Err(bad(
            "snmpv3_flags",
            flags.content.start,
            "privacy without authentication",
        ));
    }
    if bits & !7 != 0 {
        d.issues.push("snmpv3_reserved_flags_nonzero");
    }
    number(d, "message_flags", flags, u64::from(bits));
    for (mask, name) in [(1, "auth_flag"), (2, "priv_flag"), (4, "reportable_flag")] {
        number(d, name, flags, u64::from(bits & mask != 0));
    }
    number(
        d,
        "security_model",
        model,
        bounded(b, model, "snmpv3_security_model", 1, MAX_INTEGER)?,
    );
    Ok(bits)
}

fn standard<'a>(d: &mut Frame, b: &[u8], pdu: &'a Element, v: Version) -> Result<&'a Element> {
    let [id, a, index, list] = pdu.children.as_slice() else {
        return Err(bad(
            "snmp_pdu",
            pdu.content.start,
            "expected three controls and binding list",
        ));
    };
    text(d, "request_id", id, integer(b, id)?.to_string());
    if pdu.identifier == 0xa5 {
        // Counts describe the request. They never determine memory allocation.
        number(
            d,
            "non_repeaters",
            a,
            bounded(b, a, "snmp_non_repeaters", 0, MAX_INTEGER)?,
        );
        number(
            d,
            "max_repetitions",
            index,
            bounded(b, index, "snmp_max_repetitions", 0, MAX_INTEGER)?,
        );
    } else {
        let last = if v == Version::V1 { 5 } else { 18 };
        let status = bounded(b, a, "snmp_error_status", 0, last)?;
        let position = bounded(b, index, "snmp_error_index", 0, MAX_INTEGER)?;
        number(d, "error_status", a, status);
        text(d, "error_name", a, ERRORS[status as usize].into());
        number(d, "error_index", index, position);
        if pdu.identifier == 0xa2 {
            if position > list.children.len() as u64 || (status <= 1 && position != 0) {
                d.issues.push("snmp_error_index_inconsistent_with_response");
            }
        } else if status != 0 || position != 0 {
            d.issues.push("snmp_nonresponse_error_controls_nonzero");
        }
    }
    Ok(list)
}

fn trap<'a>(d: &mut Frame, b: &[u8], pdu: &'a Element) -> Result<&'a Element> {
    let [enterprise, agent, generic, specific, ticks, list] = pdu.children.as_slice() else {
        return Err(bad(
            "snmp_v1_trap",
            pdu.content.start,
            "expected five trap fields and binding list",
        ));
    };
    if let Some(name) = oid(b, enterprise)? {
        text(d, "enterprise_oid", enterprise, name);
    } else {
        d.issues.push("snmp_administrative_enterprise_oid_withheld");
    }
    text(d, "agent_address", agent, ipv4(b, agent)?);
    number(
        d,
        "generic_trap",
        generic,
        bounded(b, generic, "snmp_generic_trap", 0, 6)?,
    );
    text(
        d,
        "specific_trap",
        specific,
        integer(b, specific)?.to_string(),
    );
    expect(ticks, 0x43, "snmp_time_ticks")?;
    number(d, "time_ticks", ticks, unsigned(b, ticks)?);
    Ok(list)
}
