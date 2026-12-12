//! Ordered, independently bounded binding observations. OCTET STRING and
//! Opaque contents are never exported, decoded recursively or hashed.
use super::{
    wire::{expect, integer, ipv4, oid, unsigned},
    Version,
};
use crate::{
    ber::Element,
    framing::{
        over_bound,
        service::{add, n},
        Frame,
    },
};
use pcap_evidence_core::{depth::bad, json::Json, Result};

struct Value {
    kind: &'static str,
    visible: Option<String>,
    withheld: bool,
}

fn value(b: &[u8], e: &Element, version: Version) -> Result<Value> {
    let (kind, visible) = match e.identifier {
        2 => ("integer", Some(integer(b, e)?.to_string())),
        4 => ("octet_string", None),
        6 => ("object_identifier", oid(b, e)?),
        0x40 => ("ip_address", Some(ipv4(b, e)?)),
        0x41 => ("counter32", Some(unsigned(b, e)?.to_string())),
        0x42 => ("gauge32_or_unsigned32", Some(unsigned(b, e)?.to_string())),
        0x43 => ("time_ticks", Some(unsigned(b, e)?.to_string())),
        0x44 => ("opaque", None),
        0x46 if version != Version::V1 => ("counter64", Some(unsigned(b, e)?.to_string())),
        5 if e.content.is_empty() => ("null", None),
        0x80..=0x82 if version != Version::V1 && e.content.is_empty() => {
            let kind = ["no_such_object", "no_such_instance", "end_of_mib_view"];
            (kind[usize::from(e.identifier - 0x80)], None)
        }
        _ => {
            return Err(bad(
                "snmp_value",
                e.header.start,
                "invalid or unsupported ObjectSyntax",
            ))
        }
    };
    let withheld = visible.is_none() && matches!(e.identifier, 4 | 6 | 0x44);
    Ok(Value {
        kind,
        visible,
        withheld,
    })
}

pub(super) fn project(
    d: &mut Frame,
    b: &[u8],
    list: &Element,
    version: Version,
    tag: u8,
) -> Result<()> {
    expect(list, 0x30, "snmp_varbinds")?;
    if list.children.len() > 256 {
        return Err(over_bound("snmp_varbinds", 256));
    }
    let mut items = Vec::with_capacity(list.children.len());
    let mut ignored_value = false;
    let mut unexpected_exception = false;
    let notification = matches!(tag, 0xa6 | 0xa7);
    let mut prefix_fields = 0;
    for (i, entry) in list.children.iter().enumerate() {
        expect(entry, 0x30, "snmp_varbind")?;
        let [name, v] = entry.children.as_slice() else {
            return Err(bad(
                "snmp_varbind",
                entry.header.start,
                "expected name and value",
            ));
        };
        let name_text = oid(b, name)?;
        let data = value(b, v, version)?;
        ignored_value |= matches!(tag, 0xa0 | 0xa1 | 0xa5) && v.identifier != 5;
        unexpected_exception |= tag != 0xa2 && matches!(v.identifier, 0x80..=0x82);
        let mut fields = vec![
            ("ordinal", Json::int(i)),
            ("start", Json::int(entry.header.start)),
            ("end", Json::int(entry.end)),
            ("oid_start", Json::int(name.content.start)),
            ("oid_end", Json::int(name.end)),
            ("value_tag", v.identifier.into()),
            ("value_tag_offset", Json::int(v.header.start)),
            ("value_type", data.kind.into()),
            ("value_start", Json::int(v.content.start)),
            ("value_end", Json::int(v.end)),
            ("value_bytes", Json::int(v.content.len())),
        ];
        // RFC 3416 §§4.2.6–7 and RFC 3418 specify both names and their
        // order. A later binding with a matching name is not a substitute.
        if notification {
            let part = match (i, name_text.as_deref(), v.identifier) {
                (0, Some("1.3.6.1.2.1.1.3.0"), 0x43) => Some("sysUpTime.0"),
                (1, Some("1.3.6.1.6.3.1.1.4.1.0"), 6) => Some("snmpTrapOID.0"),
                _ => None,
            };
            if let Some(part) = part {
                fields.push(("notification_field", part.into()));
                prefix_fields += 1;
            }
        }
        if let Some(name) = name_text {
            fields.push(("oid", name.into()));
            if let Some(text) = data.visible {
                fields.push(("value", text.into()));
            } else if data.withheld {
                fields.push(("value_withheld", true.into()));
            }
        } else {
            fields.push(("oid_withheld", true.into()));
            fields.push(("value_withheld", true.into()));
        }
        items.push(Json::Object(fields));
    }
    if ignored_value {
        d.issues.push("snmp_retrieval_values_ignored_by_protocol");
    }
    if unexpected_exception {
        d.issues.push("snmp_exception_outside_response");
    }
    if notification && prefix_fields != 2 {
        d.issues
            .push("snmp_notification_prefix_incomplete_or_invalid");
    }
    n(
        d,
        "varbind_count",
        items.len() as u64,
        list.header.start,
        list.end,
    );
    add(
        d,
        "snmp_varbinds",
        Json::Array(items),
        list.header.start,
        list.end,
    );
    Ok(())
}
