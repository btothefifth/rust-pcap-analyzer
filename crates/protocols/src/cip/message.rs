//! One bounded message-router decoder for both projections. Services above
//! the common range depend on the addressed object. A reply carries no path.
use super::frame::body_start;
use crate::depth::model::{bad, le16, le32, need, uint, Limits};
use pcap_evidence_core::{json::Json, sha256, Error, Result};

pub(super) fn digest(b: &[u8]) -> Json {
    sha256::hex(&sha256::digest(b)).into()
}

pub(super) struct Decoder {
    remaining: usize,
    work: usize,
    max_depth: usize,
    pub opaque_path: bool,
    pub opaque_data: bool,
}

fn service_name(service: u8, manager: bool) -> Option<&'static str> {
    Some(match service {
        0x01 => "Get_Attributes_All",
        0x02 => "Set_Attributes_All",
        0x03 => "Get_Attribute_List",
        0x04 => "Set_Attribute_List",
        0x05 => "Reset",
        0x06 => "Start",
        0x07 => "Stop",
        0x08 => "Create",
        0x09 => "Delete",
        0x0a => "Multiple_Service_Packet",
        0x0e => "Get_Attribute_Single",
        0x10 => "Set_Attribute_Single",
        0x4e if manager => "Forward_Close",
        0x52 if manager => "Unconnected_Send",
        0x54 if manager => "Forward_Open",
        0x5b if manager => "Large_Forward_Open",
        _ => return None,
    })
}

fn status_name(status: u8) -> Option<&'static str> {
    Some(match status {
        0 => "success",
        1 => "connection_failure",
        2 => "resource_unavailable",
        3 => "invalid_parameter_value",
        4 => "path_segment_error",
        5 => "path_destination_unknown",
        6 => "partial_transfer",
        7 => "connection_lost",
        8 => "service_not_supported",
        9 => "invalid_attribute_value",
        0x0a => "attribute_list_error",
        0x0e => "attribute_not_settable",
        0x13 => "not_enough_data",
        0x14 => "attribute_not_supported",
        0x15 => "too_much_data",
        0x16 => "object_does_not_exist",
        0x1e => "embedded_service_error",
        0x1f => "vendor_specific_error",
        _ => return None,
    })
}

pub(super) struct Path {
    pub segments: Json,
    complete: bool,
    manager: bool,
}

impl Decoder {
    pub(super) fn new(b: &[u8], base: usize, l: &Limits) -> Result<Self> {
        l.validate()?;
        if b.len() > l.input_bytes || base.checked_add(b.len()).is_none() {
            return Err(Error::limit("cip_input"));
        }
        Ok(Self {
            remaining: l.elements,
            work: l.work,
            max_depth: l.depth.min(16),
            opaque_path: false,
            opaque_data: false,
        })
    }

    pub(super) fn spend(&mut self, n: usize, reason: &'static str) -> Result<()> {
        self.remaining = self
            .remaining
            .checked_sub(n)
            .ok_or_else(|| Error::limit(reason))?;
        Ok(())
    }

    fn charge(&mut self, n: usize) -> Result<()> {
        self.work = self
            .work
            .checked_sub(n)
            .ok_or_else(|| Error::limit("cip_work"))?;
        Ok(())
    }

    pub(super) fn path(&mut self, b: &[u8], base: usize) -> Result<Path> {
        self.charge(b.len())?;
        if b.len() % 2 != 0 {
            return Err(bad("cip_path", base, "unaligned padded path"));
        }
        let mut p = 0;
        let mut out = Vec::new();
        let mut complete = true;
        let mut manager = true;
        while p < b.len() {
            if out.len() >= 128 {
                return Err(Error::limit("cip_path_segments"));
            }
            self.spend(1, "cip_path_segments")?;
            let start = p;
            let tag = b[p];
            p += 1;
            let (kind, value) = match tag {
                0x20..=0x33 => {
                    let logical = tag & 0xfc;
                    let width = match tag & 3 {
                        0 => 1,
                        1 => 2,
                        2 => 4,
                        _ => return Err(bad("cip_path", base + start, "reserved logical format")),
                    };
                    if width > 1 {
                        need(b, p + 1, "cip_path_pad")?;
                        if b[p] != 0 {
                            return Err(bad("cip_path", base + p, "nonzero logical padding"));
                        }
                        p += 1;
                    }
                    need(b, p + width, "cip_logical")?;
                    let v = uint(&b[p..p + width], true)?;
                    p += width;
                    // A longer path containing the pair is not the manager.
                    manager &= matches!((out.len(), logical, v), (0, 0x20, 6) | (1, 0x24, 1));
                    let kind = match logical {
                        0x20 => "class",
                        0x24 => "instance",
                        0x28 => "member",
                        0x2c => "connection_point",
                        _ => "attribute",
                    };
                    (kind, v.to_string().into())
                }
                0x34 if b.get(p) == Some(&4) => {
                    manager = false;
                    need(b, start + 10, "cip_electronic_key")?;
                    p = start + 10;
                    (
                        "electronic_key",
                        Json::object([
                            ("format", 4u8.into()),
                            ("vendor_id", le16(b, start + 2)?.into()),
                            ("device_type", le16(b, start + 4)?.into()),
                            ("product_code", le16(b, start + 6)?.into()),
                            ("compatible", (b[start + 8] & 0x80 != 0).into()),
                            ("major_revision", (b[start + 8] & 0x7f).into()),
                            ("minor_revision", b[start + 9].into()),
                        ]),
                    )
                }
                0x91 => {
                    manager = false;
                    need(b, p + 1, "cip_symbol")?;
                    let n = usize::from(b[p]);
                    if n == 0 {
                        return Err(bad("cip_symbol", base + p, "empty ANSI extended symbol"));
                    }
                    p += 1;
                    need(b, p + n, "cip_symbol")?;
                    let value = Json::object([
                        ("octets", n.to_string().into()),
                        ("sha256", digest(&b[p..p + n])),
                    ]);
                    p += n;
                    ("ansi_extended_symbol", value)
                }
                1..=0x1f if tag & 15 != 0 => {
                    manager = false;
                    let mut port = u16::from(tag & 15);
                    let n = if tag & 16 != 0 {
                        need(b, p + 1, "cip_port_link")?;
                        let n = usize::from(b[p]);
                        if n == 0 {
                            return Err(bad(
                                "cip_port_link",
                                base + p,
                                "empty extended link address",
                            ));
                        }
                        p += 1;
                        n
                    } else {
                        1
                    };
                    if port == 15 {
                        port = le16(b, p)?;
                        p += 2;
                    }
                    need(b, p + n, "cip_port_link")?;
                    let value = Json::object([
                        ("port", port.to_string().into()),
                        ("link_octets", n.to_string().into()),
                        ("link_sha256", digest(&b[p..p + n])),
                    ]);
                    p += n;
                    ("port", value)
                }
                _ => {
                    self.opaque_path = true;
                    complete = false;
                    out.push(Json::object([
                        ("kind", "unsupported_path_tail".into()),
                        ("type_octet", tag.into()),
                        ("start", (base + start).to_string().into()),
                        ("end", (base + b.len()).to_string().into()),
                        ("sha256", digest(&b[start..])),
                    ]));
                    break;
                }
            };
            if (p - start) % 2 == 1 {
                need(b, p + 1, "cip_path_padding")?;
                if b[p] != 0 {
                    return Err(bad("cip_path_padding", base + p, "nonzero path padding"));
                }
                p += 1;
            }
            out.push(Json::object([
                ("kind", kind.into()),
                ("value", value),
                ("start", (base + start).to_string().into()),
                ("end", (base + p).to_string().into()),
            ]));
        }
        Ok(Path {
            manager: manager && complete && out.len() == 2,
            segments: Json::Array(out),
            complete,
        })
    }

    pub(super) fn message(
        &mut self,
        b: &[u8],
        base: usize,
        ordinal: Option<u16>,
        depth: usize,
    ) -> Result<Json> {
        if depth >= self.max_depth {
            return Err(Error::limit("cip_service_depth"));
        }
        self.spend(1, "cip_messages")?;
        self.charge(b.len())?;
        let at = body_start(b)?;
        let response = b[0] & 128 != 0;
        let service = b[0] & 127;
        let mut fields = vec![("service", service.into()), ("response", response.into())];
        let mut manager = false;
        if let Some(i) = ordinal {
            fields.push(("item_ordinal", i.into()));
        }
        if response {
            self.spend(usize::from(b[3]), "cip_status")?;
            fields.push(("general_status", b[2].into()));
            if let Some(name) = status_name(b[2]) {
                fields.push(("general_status_name", name.into()));
            }
            fields.push((
                "additional_status",
                Json::array(
                    b[4..at]
                        .chunks_exact(2)
                        .map(|x| Json::from(u16::from_le_bytes([x[0], x[1]]))),
                ),
            ));
            fields.push(("status_start", (base + 2).to_string().into()));
        } else {
            let path = self.path(&b[2..at], base + 2)?;
            manager = path.manager;
            let key = if ordinal.is_some() {
                "path_segments"
            } else {
                "path"
            };
            fields.push((key, path.segments));
            fields.push(("path_semantics_complete", path.complete.into()));
            fields.push(("path_words", b[1].into()));
        }
        let name = service_name(service, manager);
        if let Some(name) = name {
            fields.push(("service_name", name.into()));
        }
        let body = &b[at..];
        let offset = base + at;
        fields.push(("service_data_start", offset.to_string().into()));
        fields.push(("service_data_octets", body.len().to_string().into()));
        let hash = if ordinal.is_some() {
            "service_data_sha256"
        } else {
            "service_body_sha256"
        };
        fields.push((hash, digest(body)));

        // Ordinary MSP rejections need no table. Embedded-service failures
        // (0x1e) still carry their individual response headers.
        if service == 0x0a && (!response || matches!(b[2], 0 | 0x1e)) {
            fields.push(("services", self.multiple(body, offset, response, depth)?));
        } else if !response && service == 3 {
            let count = usize::from(le16(body, 0)?);
            if 2 + count * 2 != body.len() {
                return Err(bad(
                    "cip_attribute_list",
                    offset,
                    "attribute list length mismatch",
                ));
            }
            self.spend(count, "cip_attribute_list")?;
            fields.push((
                "attribute_ids",
                Json::array(
                    body[2..]
                        .chunks_exact(2)
                        .map(|x| Json::from(u16::from_le_bytes([x[0], x[1]]))),
                ),
            ));
        } else if manager && service == 0x52 {
            fields.push(("unconnected_send", self.unconnected(body, offset, depth)?));
        } else if manager && matches!(service, 0x54 | 0x5b) {
            fields.push((
                "forward_open",
                self.forward_open(body, offset, service == 0x5b)?,
            ));
        } else if manager && service == 0x4e {
            fields.push(("forward_close", self.forward_close(body, offset)?));
        } else if response
            && matches!(service, 0x54 | 0x5b)
            && b[2] == 0
            && body.len() >= 26
            && body[25] == 0
            && body.len() == 26 + 2 * usize::from(body[24])
        {
            // A response alone cannot establish which class received the request.
            fields.push(("forward_open_reply_candidate", open_reply(body)?));
            self.opaque_data = true;
        } else if !body.is_empty() || name.is_none() {
            self.opaque_data = true;
            fields.push(("service_body_complete_semantics", false.into()));
        }
        fields.push(("start", base.to_string().into()));
        fields.push(("end", (base + b.len()).to_string().into()));
        fields.extend(crate::claims::members(crate::claims::DEVICE_EFFECT));
        Ok(Json::Object(fields))
    }

    fn multiple(&mut self, b: &[u8], base: usize, response: bool, depth: usize) -> Result<Json> {
        let count = usize::from(le16(b, 0)?);
        if count == 0 {
            return Err(bad("cip_multi_service", base, "empty service table"));
        }
        if count > self.remaining {
            return Err(Error::limit("cip_multi_service"));
        }
        let table_end = 2 + 2 * count;
        need(b, table_end, "cip_multi_offsets")?;
        let mut offsets = Vec::with_capacity(count + 1);
        for i in 0..count {
            let p = usize::from(le16(b, 2 + 2 * i)?);
            if (i == 0 && p != table_end)
                || p >= b.len()
                || offsets.last().is_some_and(|last| *last >= p)
            {
                return Err(bad(
                    "cip_multi_offsets",
                    base + 2 + 2 * i,
                    "invalid ordered offset",
                ));
            }
            offsets.push(p);
        }
        offsets.push(b.len());
        let mut children = Vec::with_capacity(count);
        for pair in offsets.windows(2) {
            let start = pair[0];
            let child = &b[start..pair[1]];
            if (child[0] & 128 != 0) != response {
                return Err(bad(
                    "cip_multi_service",
                    base + start,
                    "mixed service directions",
                ));
            }
            children.push(self.message(child, base + start, None, depth + 1)?);
        }
        Ok(Json::Array(children))
    }

    fn unconnected(&mut self, b: &[u8], base: usize, depth: usize) -> Result<Json> {
        need(b, 6, "unconnected_send")?;
        let len = usize::from(le16(b, 2)?);
        let route = 4 + len + len % 2;
        need(b, route + 2, "unconnected_send_route")?;
        if len < 2
            || b[4] & 128 != 0
            || (len % 2 == 1 && b[4 + len] != 0)
            || b[route + 1] != 0
            || route + 2 + usize::from(b[route]) * 2 != b.len()
        {
            return Err(bad(
                "unconnected_send",
                base,
                "invalid embedded request, padding or route",
            ));
        }
        let embedded = self.message(&b[4..4 + len], base + 4, None, depth + 1)?;
        let path = self.path(&b[route + 2..], base + route + 2)?;
        Ok(Json::object([
            ("priority_time_tick", b[0].into()),
            ("timeout_ticks", b[1].into()),
            ("embedded_message", embedded),
            ("route_path", path.segments),
        ]))
    }

    fn forward_open(&mut self, body: &[u8], base: usize, large: bool) -> Result<Json> {
        let params = if large { 4 } else { 2 };
        let ot = 26;
        let to = ot + params + 4;
        let tt = to + params;
        need(body, tt + 2, "forward_open")?;
        if body[18] > 7
            || body[19..22] != [0; 3]
            || body.len() != tt + 2 + 2 * usize::from(body[tt + 1])
        {
            return Err(bad(
                "forward_open",
                base,
                "invalid reserved fields or connection path extent",
            ));
        }
        let path = self.path(&body[tt + 2..], base + tt + 2)?;
        Ok(Json::object([
            ("ot_connection_id", le32(body, 2)?.into()),
            ("to_connection_id", le32(body, 6)?.into()),
            ("connection_serial", le16(body, 10)?.into()),
            ("originator_vendor", le16(body, 12)?.into()),
            ("originator_serial_sha256", digest(&body[14..18])),
            ("timeout_multiplier", body[18].into()),
            ("ot_rpi_us", le32(body, 22)?.into()),
            (
                "ot_parameters",
                uint(&body[ot..ot + params], true)?.to_string().into(),
            ),
            ("to_rpi_us", le32(body, ot + params)?.into()),
            (
                "to_parameters",
                uint(&body[to..to + params], true)?.to_string().into(),
            ),
            ("transport_trigger", body[tt].into()),
            ("connection_path", path.segments),
        ]))
    }

    fn forward_close(&mut self, body: &[u8], base: usize) -> Result<Json> {
        need(body, 12, "forward_close")?;
        if body[11] != 0 || body.len() != 12 + 2 * usize::from(body[10]) {
            return Err(bad(
                "forward_close",
                base,
                "invalid reserved byte or connection path extent",
            ));
        }
        Ok(Json::object([
            ("priority_time_tick", body[0].into()),
            ("timeout_ticks", body[1].into()),
            ("connection_serial", le16(body, 2)?.into()),
            ("originator_vendor", le16(body, 4)?.into()),
            ("originator_serial_sha256", digest(&body[6..10])),
            (
                "connection_path",
                self.path(&body[12..], base + 12)?.segments,
            ),
        ]))
    }
}

fn open_reply(body: &[u8]) -> Result<Json> {
    Ok(Json::object([
        ("ot_connection_id", le32(body, 0)?.into()),
        ("to_connection_id", le32(body, 4)?.into()),
        ("connection_serial", le16(body, 8)?.into()),
        ("originator_vendor", le16(body, 10)?.into()),
        ("originator_serial_sha256", digest(&body[12..16])),
        ("ot_api_us", le32(body, 16)?.into()),
        ("to_api_us", le32(body, 20)?.into()),
        ("application_reply_sha256", digest(&body[26..])),
    ]))
}
