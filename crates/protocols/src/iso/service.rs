//! Shared S7 job and reply grammar. Input is one length-checked S7 PDU.
//! All offsets here start at the protocol ID. See docs/product/S7_FIELDS.md.
mod project;
pub(super) use project::{depth, frame};

use super::S7Header;
use crate::framing::be16;
use pcap_evidence_core::{depth::bad, Error, Result};

enum Service<'a> {
    Opaque(Unsupported, usize),
    Setup {
        caller: u16,
        callee: u16,
        pdu_length: u16,
    },
    Variables(Vec<Item<'a>>),
}

enum Unsupported {
    Status,
    Rosctr,
    Empty,
    Function,
    Syntax,
    Address,
    Transport,
}

impl Unsupported {
    fn code(&self) -> &'static str {
        match self {
            Self::Status => "s7_header_error_body_opaque",
            Self::Rosctr => "s7_rosctr_body_opaque",
            Self::Empty => "s7_empty_parameters",
            Self::Function => "s7_service_not_read_write_var",
            Self::Syntax => "s7_variable_specification_outside_s7any",
            Self::Address => "s7_address_outside_classic_subset",
            Self::Transport => "s7_data_transport_size",
        }
    }
}

enum Item<'a> {
    Read(Address),
    Write(Address, Data<'a>),
    ReadResult(Data<'a>),
    WriteResult { code: u8, at: usize },
}

struct Address {
    at: usize,
    transport_size: u8,
    element_bits: u8,
    elements: u16,
    db: u16,
    area: u8,
    bit_address: u32,
}

#[derive(Clone, Copy)]
enum Unit {
    Bits,
    Bytes,
    Empty,
}

impl Unit {
    fn as_str(self) -> &'static str {
        match self {
            Self::Bits => "bits",
            Self::Bytes => "bytes",
            Self::Empty => "none",
        }
    }
}

struct Data<'a> {
    at: usize,
    code: u8,
    transport: u8,
    declared: u16,
    unit: Unit,
    bytes: &'a [u8],
    pad: Option<u8>,
}

impl Data<'_> {
    fn end(&self) -> usize {
        self.at + 4 + self.bytes.len()
    }
}

// Every check is inside a complete PDU. More TCP bytes cannot satisfy an
// item which runs into the next section, or an absent alignment byte.
fn part<'a>(b: &'a [u8], at: usize, len: usize, field: &'static str) -> Result<&'a [u8]> {
    b.get(at..at + len)
        .ok_or_else(|| bad(field, at, "item exceeds declared section"))
}

fn function(b: &[u8], h: S7Header) -> Option<u8> {
    (matches!(h.rosctr, 1 | 3)
        && h.parameter_length != 0
        && (h.length != 12 || b[10..12] == [0, 0]))
    .then(|| b[h.length])
}

fn parse(b: &[u8], h: S7Header, limit: usize) -> Result<Service<'_>> {
    let header = h.length;
    if h.length == 12 && (b[10] != 0 || b[11] != 0) {
        return Ok(Service::Opaque(Unsupported::Status, header));
    }
    let Some(f) = function(b, h) else {
        let reason = if h.parameter_length == 0 {
            Unsupported::Empty
        } else {
            Unsupported::Rosctr
        };
        return Ok(Service::Opaque(reason, header));
    };
    let data_at = header + h.parameter_length;
    let params = &b[..data_at];
    if f == 0xf0 {
        if h.parameter_length != 8 || h.data_length != 0 || params[header + 1] != 0 {
            return Err(bad(
                "s7_setup",
                header,
                "invalid setup extent or reserved byte",
            ));
        }
        return Ok(Service::Setup {
            caller: be16(b, header + 2),
            callee: be16(b, header + 4),
            pdu_length: be16(b, header + 6),
        });
    }
    if !matches!(f, 4 | 5) {
        return Ok(Service::Opaque(Unsupported::Function, header));
    }
    let count = usize::from(part(params, header + 1, 1, "s7_items")?[0]);
    if count == 0 {
        return Err(bad("s7_items", header + 1, "empty variable list"));
    }
    if count > limit {
        return Err(Error::limit("s7_items"));
    }
    let job = h.rosctr == 1;
    let mut param = header + 2;
    let mut data = data_at;
    let mut items = Vec::with_capacity(count);
    for i in 0..count {
        let address = if job {
            let head = part(params, param, 2, "s7_varspec")?;
            if head[0] != 0x12 {
                return Ok(Service::Opaque(Unsupported::Syntax, param));
            }
            let spec = part(params, param + 2, usize::from(head[1]), "s7_varspec")?;
            if spec.is_empty() {
                return Err(bad("s7_varspec", param, "missing syntax identifier"));
            }
            if spec[0] != 0x10 {
                return Ok(Service::Opaque(Unsupported::Syntax, param));
            }
            if spec.len() != 10 {
                return Err(bad("s7_varspec", param, "S7ANY requires ten octets"));
            }
            // Unsupported area codes include timers and counters, which are
            // not byte/bit addresses. Do not turn them into DB offsets.
            if !matches!(spec[6], 0x81..=0x87) || spec[7] & 0xf8 != 0 {
                return Ok(Service::Opaque(Unsupported::Address, param));
            }
            let element_bits = match spec[1] {
                1 => 1,
                2 | 3 => 8,
                4 | 5 => 16,
                6..=8 => 32,
                _ => return Ok(Service::Opaque(Unsupported::Address, param)),
            };
            let a = Address {
                at: param,
                transport_size: spec[1],
                element_bits,
                elements: be16(spec, 2),
                db: be16(spec, 4),
                area: spec[6],
                bit_address: u32::from_be_bytes([0, spec[7], spec[8], spec[9]]),
            };
            if a.elements == 0 {
                return Err(bad("s7_element_count", param + 4, "zero elements"));
            }
            param += 12;
            Some(a)
        } else {
            None
        };
        let item = match (address, f) {
            (Some(address), 4) => Item::Read(address),
            (None, 5) => {
                let code = part(b, data, 1, "s7_write_results")?[0];
                data += 1;
                Item::WriteResult { code, at: data - 1 }
            }
            (address, _) => {
                let Some(value) = descriptor(b, data, i + 1 < count, address.as_ref())? else {
                    return Ok(Service::Opaque(Unsupported::Transport, data));
                };
                data = value.end() + usize::from(value.pad.is_some());
                if let Some(address) = address {
                    Item::Write(address, value)
                } else {
                    Item::ReadResult(value)
                }
            }
        };
        items.push(item);
    }
    if param != data_at {
        return Err(bad("s7_parameters", param, "unconsumed parameter bytes"));
    }
    if data != b.len() {
        return Err(bad("s7_data", data, "unconsumed data bytes"));
    }
    Ok(Service::Variables(items))
}

fn descriptor<'a>(
    b: &'a [u8],
    at: usize,
    another: bool,
    write: Option<&Address>,
) -> Result<Option<Data<'a>>> {
    let header = part(b, at, 4, "s7_data_header")?;
    let code = header[0];
    let transport = header[1];
    let declared = be16(header, 2);
    let n = usize::from(declared);
    if write.is_some() && code != 0 {
        return Err(bad("s7_write_reserved", at, "reserved octet must be zero"));
    }
    let (unit, size) = match transport {
        3..=5 => (Unit::Bits, n.div_ceil(8)),
        6 | 7 | 9 => (Unit::Bytes, n),
        0 if n == 0 && write.is_none() && code != 0xff => (Unit::Empty, 0),
        0 => return Err(bad("s7_null_data", at, "invalid NULL data descriptor")),
        _ => return Ok(None),
    };
    let bytes = part(b, at + 4, size, "s7_data")?;
    if let Some(address) = write {
        let expected = usize::from(address.elements) * usize::from(address.element_bits);
        let bits = match unit {
            Unit::Bits => n,
            Unit::Bytes => n * 8,
            Unit::Empty => 0,
        };
        if bits != expected {
            return Err(bad(
                "s7_write_length",
                at + 2,
                "length disagrees with S7ANY element count",
            ));
        }
    }
    let pad = if another && size % 2 == 1 {
        Some(part(b, at + 4 + size, 1, "s7_fill")?[0])
    } else {
        None
    };
    Ok(Some(Data {
        at,
        code,
        transport,
        declared,
        unit,
        bytes,
        pad,
    }))
}
