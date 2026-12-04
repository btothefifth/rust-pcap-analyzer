//! BACnet service fields over a framed BACnet/IP envelope, not device execution or
//! conformance. Public contract: docs/product/SERVICE_FIELDS.md. Unknown variants stay opaque.
use crate::framing::service::*;
use crate::framing::Frame;
use pcap_evidence_core::{json::Json, sha256, Error, Result};
#[derive(Clone, Debug)]
struct Tag {
    number: u8,
    context: bool,
    opening: bool,
    closing: bool,
    start: usize,
    value: usize,
    end: usize,
}
fn tag(b: &[u8], at: &mut usize) -> Result<Tag> {
    let start = *at;
    let first = take(b, *at, 1)?[0];
    *at += 1;
    let mut number = first >> 4;
    if number == 15 {
        number = take(b, *at, 1)?[0];
        *at += 1;
        if number == 255 {
            return Err(invalid("bacnet_tag", "reserved extended tag"));
        }
    }
    let context = first & 8 != 0;
    let lvt = first & 7;
    if lvt >= 6 {
        if !context {
            return Err(invalid("bacnet_tag", "application opening/closing tag"));
        }
        return Ok(Tag {
            number,
            context,
            opening: lvt == 6,
            closing: lvt == 7,
            start,
            value: *at,
            end: *at,
        });
    }
    let mut length = usize::from(lvt);
    if !context && number == 1 {
        if lvt > 1 {
            return Err(invalid("bacnet_boolean", "boolean outside zero/one"));
        }
        length = 0;
    } else if lvt == 5 {
        let ext = take(b, *at, 1)?[0];
        *at += 1;
        length = match ext {
            254 => {
                let raw = take(b, *at, 2)?;
                *at += 2;
                usize::from(u16::from_be_bytes([raw[0], raw[1]]))
            }
            255 => {
                let raw = take(b, *at, 4)?;
                *at += 4;
                usize::try_from(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
                    .map_err(|_| Error::limit("bacnet_length"))?
            }
            _ => usize::from(ext),
        };
    }
    if !context && number == 0 && length != 0 {
        return Err(invalid("bacnet_null", "NULL with a payload"));
    }
    let value = *at;
    take(b, value, length)?;
    *at += length;
    Ok(Tag {
        number,
        context,
        opening: false,
        closing: false,
        start,
        value,
        end: *at,
    })
}
fn expected(b: &[u8], at: &mut usize, number: u8, context: bool) -> Result<Tag> {
    let t = tag(b, at)?;
    if t.number != number || t.context != context || t.opening || t.closing {
        return Err(invalid("bacnet_service", "unexpected field tag/order"));
    }
    Ok(t)
}
fn tagged_number(b: &[u8], t: &Tag) -> Result<u64> {
    number(take(b, t.value, t.end - t.value)?)
}
fn object_id(d: &mut Frame, b: &[u8], t: &Tag) -> Result<()> {
    if t.end - t.value != 4 {
        return Err(invalid(
            "bacnet_object",
            "object identifier must have four octets",
        ));
    }
    let value = tagged_number(b, t)?;
    n(d, "object_type", value >> 22, t.value, t.end);
    n(d, "object_instance", value & 0x3fffff, t.value, t.end);
    Ok(())
}
fn value_container(b: &[u8], at: &mut usize) -> Result<(usize, usize, Vec<Json>)> {
    let first = tag(b, at)?;
    if !first.context || first.number != 3 || !first.opening {
        return Err(invalid("bacnet_value", "expected opening tag three"));
    }
    let mut stack = vec![3u8];
    let mut observed = Vec::new();
    let value_start = *at;
    while !stack.is_empty() {
        if observed.len() >= 256 {
            return Err(Error::limit("bacnet_value_tags"));
        }
        let t = tag(b, at)?;
        if t.opening {
            if stack.len() >= 16 {
                return Err(Error::limit("bacnet_value_depth"));
            }
            stack.push(t.number);
        } else if t.closing {
            if stack.pop() != Some(t.number) {
                return Err(invalid("bacnet_value", "mismatched closing tag"));
            }
            if stack.is_empty() {
                if observed.is_empty() {
                    return Err(invalid("bacnet_value", "empty property value"));
                }
                return Ok((value_start, t.start, observed));
            }
        }
        observed.push(Json::object([
            ("tag", t.number.into()),
            ("context", t.context.into()),
            ("opening", t.opening.into()),
            ("closing", t.closing.into()),
            ("start", t.start.to_string().into()),
            ("value_start", t.value.to_string().into()),
            ("end", t.end.to_string().into()),
        ]));
    }
    Err(invalid("bacnet_value", "unclosed property value"))
}
fn bacnet(b: &[u8], d: &mut Frame) -> Result<()> {
    let function = take(b, 1, 1)?[0];
    let mut at = match function {
        4 => 10,
        9..=11 => 4,
        _ => return Ok(()),
    };
    let ctl = take(b, at, 2)?[1];
    at += 2;
    if ctl & 0x20 != 0 {
        let len = usize::from(take(b, at, 3)?[2]);
        take(b, at + 3, len)?;
        at += 3 + len;
    }
    if ctl & 8 != 0 {
        let len = usize::from(take(b, at, 3)?[2]);
        take(b, at + 3, len)?;
        at += 3 + len;
    }
    if ctl & 0x20 != 0 {
        take(b, at, 1)?;
        at += 1;
    }
    if ctl & 0x80 != 0 {
        return Ok(());
    }
    let apdu = at;
    let control = take(b, at, 1)?[0];
    let kind = control >> 4;
    if matches!(kind, 0 | 3) && control & 8 != 0 {
        d.issues
            .push("segmented_bacnet_service_requires_reassembly");
        return Ok(());
    }
    let (service, header) = match kind {
        0 => (take(b, at, 4)?[3], 4),
        1 => (take(b, at, 2)?[1], 2),
        3 => (take(b, at, 3)?[2], 3),
        _ => return Ok(()),
    };
    n(
        d,
        "service_choice",
        u64::from(service),
        at + header - 1,
        at + header,
    );
    if kind == 0 || kind == 3 {
        let offset = if kind == 0 { 2 } else { 1 };
        n(
            d,
            "invoke_id",
            u64::from(b[at + offset]),
            at + offset,
            at + offset + 1,
        );
    }
    at += header;
    let understood = match (kind, service) {
        (1, 8) => {
            if at < b.len() {
                let low = expected(b, &mut at, 0, true)?;
                let high = expected(b, &mut at, 1, true)?;
                let a = tagged_number(b, &low)?;
                let z = tagged_number(b, &high)?;
                if a > z || z > 0x3fffff {
                    return Err(invalid("who_is_range", "invalid device instance interval"));
                }
                n(d, "device_instance_low", a, low.value, low.end);
                n(d, "device_instance_high", z, high.value, high.end);
            }
            true
        }
        (1, 0) => {
            let id = expected(b, &mut at, 12, false)?;
            object_id(d, b, &id)?;
            if tagged_number(b, &id)? >> 22 != 8 {
                return Err(invalid(
                    "i_am_object",
                    "I-Am requires a device object identifier",
                ));
            }
            let size = expected(b, &mut at, 2, false)?;
            let segmentation = expected(b, &mut at, 9, false)?;
            let vendor = expected(b, &mut at, 2, false)?;
            let apdu_size = tagged_number(b, &size)?;
            let seg = tagged_number(b, &segmentation)?;
            let v = tagged_number(b, &vendor)?;
            if apdu_size == 0 || seg > 3 || v > 65535 {
                return Err(invalid(
                    "i_am_fields",
                    "I-Am field outside its bounded range",
                ));
            }
            n(d, "maximum_apdu", apdu_size, size.value, size.end);
            n(
                d,
                "segmentation_supported",
                seg,
                segmentation.value,
                segmentation.end,
            );
            n(d, "vendor_id", v, vendor.value, vendor.end);
            true
        }
        (0, 12 | 15) | (3, 12) => {
            let id = expected(b, &mut at, 0, true)?;
            object_id(d, b, &id)?;
            let property = expected(b, &mut at, 1, true)?;
            n(
                d,
                "property_identifier",
                tagged_number(b, &property)?,
                property.value,
                property.end,
            );
            if at < b.len() && b[at] >> 4 == 2 && b[at] & 8 != 0 {
                let array = expected(b, &mut at, 2, true)?;
                n(
                    d,
                    "property_array_index",
                    tagged_number(b, &array)?,
                    array.value,
                    array.end,
                );
            }
            if service == 15 || kind == 3 {
                let (start, end, tags) = value_container(b, &mut at)?;
                add(d, "property_value_tags", Json::Array(tags), start, end);
                add(
                    d,
                    "property_value_sha256",
                    sha256::hex(&sha256::digest(&b[start..end])).into(),
                    start,
                    end,
                );
                if service == 15 && at < b.len() {
                    let priority = expected(b, &mut at, 4, true)?;
                    let value = tagged_number(b, &priority)?;
                    if !(1..=16).contains(&value) {
                        return Err(invalid("write_priority", "priority outside 1..16"));
                    }
                    n(d, "write_priority", value, priority.value, priority.end);
                }
                d.issues
                    .push("property_value_type_and_device_effect_not_established");
            }
            true
        }
        _ => false,
    };
    if understood {
        if at != b.len() {
            return Err(invalid(
                "bacnet_service",
                "trailing or duplicated service fields",
            ));
        }
        d.support = "implemented-partial";
        d.issues
            .retain(|issue| *issue != "bacnet_service_and_object_semantics_opaque");
        d.issues.push("bacnet_service_subset_not_device_semantics");
        n(
            d,
            "service_payload_start",
            (apdu + header) as u64,
            apdu,
            apdu + header,
        );
    }
    Ok(())
}
/// BACnet/IP service fields over a framed envelope. Invoked by the Protocol::decode
/// facade before its range/duplicate-key checks. Thus the plugin, JSON/TLV and GUI
/// receive the SAME new field records.
pub fn extend_bacnet_ip(bytes: &[u8], decoded: &mut Frame) -> Result<()> {
    let b = take(bytes, 0, decoded.consumed)?;
    bacnet(b, decoded)
}
