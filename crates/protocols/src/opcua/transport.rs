//! OPC 10000-6, sections 7.1.2 and 6.7.2. Only the unprotected part of a
//! complete UA TCP chunk is inspected here. Neither a policy URI nor plausible
//! sequence bytes establish a channel's security mode.
use crate::depth::model::bad;
use pcap_evidence_core::{sha256, Result};
use std::ops::Range;

const NONE: &[u8] = b"http://opcfoundation.org/UA/SecurityPolicy#None";

pub(super) struct Channel {
    pub start: usize,
    pub allows_none: bool,
}

pub(super) enum Value {
    Text(String),
    Flag(bool),
}

pub(super) struct Item {
    pub name: &'static str,
    pub value: Value,
    pub range: Range<usize>,
    pub basis: &'static str,
}

pub(super) struct Header {
    pub fields: Vec<Item>,
    pub channel: Option<Channel>,
}

// A short field inside an already framed chunk is malformed. It cannot be
// completed from a following chunk even if received in the same TCP segment.
struct Cursor<'a> {
    b: &'a [u8],
    at: usize,
    fields: Vec<Item>,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, size: usize, name: &'static str) -> Result<&'a [u8]> {
        let start = self.at;
        if size > self.b.len() - start {
            return Err(bad(name, start, "field exceeds declared UA TCP chunk"));
        }
        self.at += size;
        Ok(&self.b[start..self.at])
    }

    fn text(
        &mut self,
        name: &'static str,
        value: impl ToString,
        range: Range<usize>,
        basis: &'static str,
    ) {
        self.fields.push(Item {
            name,
            value: Value::Text(value.to_string()),
            range,
            basis,
        });
    }

    fn unsigned(&mut self, name: &'static str) -> Result<u32> {
        let start = self.at;
        let b = self.take(4, name)?;
        let value = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        self.text(name, value, start..self.at, "wire_unsigned");
        Ok(value)
    }

    fn bytes(&mut self, name: &'static str, max: usize) -> Result<Option<&'a [u8]>> {
        let start = self.at;
        let b = self.take(4, name)?;
        let len = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        self.text(name, len, start..self.at, "wire_signed");
        match len {
            -1 => Ok(None),
            n if n >= 0 && n as usize <= max => self.take(n as usize, name).map(Some),
            _ => Err(bad(name, start, "invalid UA length")),
        }
    }

    fn string(
        &mut self,
        name: &'static str,
        digest: &'static str,
        max: usize,
    ) -> Result<Option<&'a [u8]>> {
        let start = self.at + 4;
        let Some(value) = self.bytes(name, max)? else {
            return Ok(None);
        };
        std::str::from_utf8(value).map_err(|_| bad(name, start, "invalid UTF-8"))?;
        self.text(
            digest,
            sha256::hex(&sha256::digest(value)),
            start..self.at,
            "ua_utf8_sha256",
        );
        Ok(Some(value))
    }

    fn endpoint(&mut self) -> Result<()> {
        self.string("endpoint_url_length", "endpoint_url_sha256", 4095)?;
        Ok(())
    }

    fn present(&mut self, len: &'static str, name: &'static str, max: usize) -> Result<bool> {
        let start = self.at;
        let bytes = self.bytes(len, max)?.unwrap_or_default();
        let present = !bytes.is_empty();
        self.fields.push(Item {
            name,
            value: Value::Flag(present),
            range: start..self.at,
            basis: "ua_byte_string_presence",
        });
        Ok(present)
    }

    fn asymmetric(&mut self) -> Result<bool> {
        let start = self.at;
        let uri = self.string(
            "security_policy_uri_length",
            "security_policy_uri_sha256",
            255,
        )?;
        let policy = match uri {
            None | Some([]) => "unspecified",
            Some(NONE) => "none",
            Some(_) => "other",
        };
        self.text(
            "security_policy",
            policy,
            start..self.at,
            "ua_policy_uri_class",
        );
        let cert = self.present(
            "sender_certificate_length",
            "sender_certificate_present",
            self.b.len(),
        )?;
        let thumb_at = self.at;
        let thumb = self.present(
            "receiver_thumbprint_length",
            "receiver_thumbprint_present",
            20,
        )?;
        if thumb && self.at - thumb_at != 24 {
            return Err(bad(
                "ua_thumbprint",
                thumb_at,
                "expected a 20-byte thumbprint",
            ));
        }
        Ok(uri == Some(NONE) && !cert && !thumb)
    }
}

pub(super) fn known(ty: &[u8]) -> bool {
    matches!(
        ty,
        b"HEL" | b"ACK" | b"RHE" | b"ERR" | b"OPN" | b"MSG" | b"CLO"
    )
}

/// Both callers have established that this is exactly one complete chunk.
pub(super) fn parse(b: &[u8]) -> Result<Header> {
    let ty = &b[..3];
    if b[3] != b'F' && !(ty == b"MSG" && matches!(b[3], b'A' | b'C')) {
        return Err(bad("ua_chunk", 3, "only MSG can continue or abort"));
    }
    let mut c = Cursor {
        b,
        at: 4,
        fields: Vec::new(),
    };
    c.unsigned("message_size")?;
    let channel = match ty {
        b"HEL" | b"ACK" => {
            for name in [
                "protocol_version",
                "receive_buffer",
                "send_buffer",
                "max_message",
                "max_chunks",
            ] {
                c.unsigned(name)?;
            }
            if ty == b"HEL" {
                c.endpoint()?;
            }
            None
        }
        b"RHE" => {
            c.string("server_uri_length", "server_uri_sha256", 4095)?;
            c.endpoint()?;
            None
        }
        b"ERR" => {
            let code = c.unsigned("status")?;
            c.text(
                "status_severity",
                super::names::severity(code),
                8..12,
                "ua_status_severity",
            );
            if let Some(label) = super::names::status(code) {
                c.text("status_name", label, 8..12, "ua_status_code");
            }
            c.string("reason_length", "reason_sha256", 4096)?;
            None
        }
        b"OPN" | b"CLO" | b"MSG" => {
            c.unsigned("channel_id")?;
            let allows_none = if ty == b"OPN" {
                c.asymmetric()?
            } else {
                c.unsigned("token_id")?;
                true
            };
            // Part 6 §6.7.2.5 fixes the sequence header at eight bytes.
            // Check its extent even when the payload must stay opaque.
            if b.len() - c.at < 8 {
                return Err(bad("ua_sequence", c.at, "missing sequence header space"));
            }
            Some(Channel {
                start: c.at,
                allows_none,
            })
        }
        _ => return Err(bad("ua_message_type", 0, "unknown message type")),
    };
    if channel.is_none() && c.at != b.len() {
        return Err(bad(
            "ua_transport",
            c.at,
            "trailing bytes in UA TCP message",
        ));
    }
    Ok(Header {
        fields: c.fields,
        channel,
    })
}
