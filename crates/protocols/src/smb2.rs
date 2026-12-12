//! Passive SMB2 on Direct TCP ([MS-SMB2] §§2.1, 2.2.1, 2.2.3–4, 2.2.41–42).
//! Message offsets exclude the transport prefix. No key, signature, security
//! buffer, file path or file data is retained by the decoder.
use crate::{
    framing::{bad, be32, le16, le32, over_bound},
    json::Json,
    Framer, Framing, ProbeInput, ProbeResult, ProbeTransport, Result,
};
use std::ops::Range;

pub const TCP_PREFIX: usize = 4;
const MAX_MESSAGE: usize = 0xff_ffff;
const HEADER: usize = 64;
const MAX_COMMANDS: usize = 64;
const MAX_DIALECTS: usize = 128;
const MAX_CONTEXTS: usize = 64;

pub struct TcpFramer;
impl Framer for TcpFramer {
    type Defect = crate::Error;

    fn frame(&self, bytes: &[u8]) -> Framing<Self::Defect> {
        if bytes.len() < TCP_PREFIX {
            return Framing::NeedMore {
                minimum_total: TCP_PREFIX,
            };
        }
        // The leading zero and three-byte big-endian size form one u32.
        let size = be32(bytes, 0) as usize;
        if !(4..=MAX_MESSAGE).contains(&size) {
            return Framing::Invalid(bad("smb_tcp", "invalid Direct TCP header"));
        }
        let length = TCP_PREFIX + size;
        if bytes.len() < length {
            Framing::NeedMore {
                minimum_total: length,
            }
        } else {
            Framing::Unit { length }
        }
    }
}

pub fn probe(input: &ProbeInput<'_>) -> ProbeResult {
    let b = input.prefix;
    if input.transport == ProbeTransport::Tcp
        && b.len() >= TCP_PREFIX + 4
        && matches!(
            &b[TCP_PREFIX..TCP_PREFIX + 4],
            b"\xfeSMB" | b"\xfdSMB" | b"\xfcSMB"
        )
        && !matches!(TcpFramer.frame(b), Framing::Invalid(_))
    {
        ProbeResult::structural("smb2", TCP_PREFIX + 4)
    } else {
        ProbeResult::NoMatch
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transform {
    Encrypted,
    Compressed,
}

#[derive(Debug)]
pub struct Message {
    transform: Option<Transform>,
    commands: Vec<Command>,
}

#[derive(Debug)]
pub struct Command {
    wire: Range<usize>,
    header: Header,
    negotiate: Option<Negotiate>,
}

impl Command {
    /// Includes any padding before the next header.
    pub fn wire(&self) -> Range<usize> {
        self.wire.clone()
    }
    pub fn header(&self) -> &Header {
        &self.header
    }
    pub fn negotiate(&self) -> Option<&Negotiate> {
        self.negotiate.as_ref()
    }
}

/// Raw wire identifiers. Related operations can carry placeholder values.
#[derive(Debug)]
pub struct Header {
    pub command: u16,
    pub flags: u32,
    pub next_command_offset: u32,
    pub message_id: u64,
    pub session_id: u64,
    pub credit_charge: u16,
    pub credits: u16,
    pub status: Option<u32>,
    pub target: Target,
}

#[derive(Debug, Clone, Copy)]
pub enum Target {
    Tree(u32),
    Async(u64),
}

#[derive(Debug)]
pub struct Negotiate {
    pub security_mode: u16,
    pub capabilities: u32,
    pub dialects: Dialects,
    pub contexts: Vec<Context>,
}

#[derive(Debug)]
pub enum Dialects {
    Offered(Vec<u16>),
    Reply {
        revision: u16,
        max_transact_size: u32,
        max_read_size: u32,
        max_write_size: u32,
        security_buffer_length: u16,
    },
}

#[derive(Debug)]
pub struct Context {
    pub kind: u16,
    pub wire: Range<usize>,
}

fn le64(b: &[u8], at: usize) -> u64 {
    u64::from(le32(b, at)) | (u64::from(le32(b, at + 4)) << 32)
}

impl Header {
    fn read(b: &[u8]) -> Result<Self> {
        if b.len() < HEADER || !b.starts_with(b"\xfeSMB") || le16(b, 4) != 64 {
            return Err(bad("smb2_header", "invalid SMB2 signature or header size"));
        }
        let flags = le32(b, 16);
        Ok(Self {
            command: le16(b, 12),
            flags,
            next_command_offset: le32(b, 20),
            message_id: le64(b, 24),
            session_id: le64(b, 40),
            credit_charge: le16(b, 6),
            credits: le16(b, 14),
            // In requests this word is dialect-specific, never a result.
            status: (flags & 1 != 0).then(|| le32(b, 8)),
            target: if flags & 2 != 0 {
                Target::Async(le64(b, 32))
            } else {
                Target::Tree(le32(b, 36))
            },
        })
    }
}

/// Decode one complete Direct TCP payload, without its four-byte prefix.
/// Unlike a datagram this can include large opaque reads and writes. The
/// 24-bit transport length bounds offsets. Lists have independent limits.
pub fn decode(bytes: &[u8]) -> Result<Message> {
    if bytes.len() > MAX_MESSAGE {
        return Err(over_bound("smb2_message_bytes", MAX_MESSAGE));
    }
    let transform = match bytes.get(..4) {
        Some(b"\xfdSMB") => Some((Transform::Encrypted, 52)),
        // The chained form needs at least the first payload header.
        Some(b"\xfcSMB") => Some((Transform::Compressed, 16)),
        _ => None,
    };
    if let Some((kind, minimum)) = transform {
        if bytes.len() < minimum {
            return Err(bad("smb2_transform", "short transform envelope"));
        }
        return Ok(Message {
            transform: Some(kind),
            commands: Vec::new(),
        });
    }
    let mut commands = Vec::new();
    let mut start = 0;
    loop {
        if commands.len() >= MAX_COMMANDS {
            return Err(over_bound("smb2_commands", MAX_COMMANDS));
        }
        let remaining = &bytes[start..];
        let header = Header::read(remaining)?;
        let next = header.next_command_offset as usize;
        let size = if next == 0 {
            remaining.len()
        } else if next >= HEADER && next % 8 == 0 && next <= remaining.len() - HEADER {
            next
        } else {
            return Err(bad("smb2_next_command", "invalid next header offset"));
        };
        // Error replies have a different body. A bare legacy header is a
        // header observation only, even when its command code is zero.
        let negotiate =
            if header.command == 0 && size > HEADER && matches!(header.target, Target::Tree(_)) {
                let command = &remaining[..size];
                match header.status {
                    None => Some(request(command, start)?),
                    Some(0) => Some(reply(command, start)?),
                    Some(_) => None,
                }
            } else {
                None
            };
        commands.push(Command {
            wire: start..start + size,
            header,
            negotiate,
        });
        if next == 0 {
            break;
        }
        start += next;
    }
    Ok(Message {
        transform: None,
        commands,
    })
}

fn request(b: &[u8], start: usize) -> Result<Negotiate> {
    if b.len() < 100 || le16(b, 64) != 36 {
        return Err(bad("smb2_negotiate_request", "invalid fixed request"));
    }
    let count = usize::from(le16(b, 66));
    if count > MAX_DIALECTS {
        return Err(over_bound("smb2_dialects", MAX_DIALECTS));
    }
    let end = 100 + 2 * count;
    if count == 0 || end > b.len() {
        return Err(bad("smb2_dialects", "missing or incomplete dialect array"));
    }
    let dialects: Vec<_> = (100..end).step_by(2).map(|p| le16(b, p)).collect();
    let contexts = if dialects.contains(&0x0311) {
        contexts(b, start, end, le32(b, 92), le16(b, 96))?
    } else {
        Vec::new()
    };
    Ok(Negotiate {
        security_mode: le16(b, 68),
        capabilities: le32(b, 72),
        dialects: Dialects::Offered(dialects),
        contexts,
    })
}

fn reply(b: &[u8], start: usize) -> Result<Negotiate> {
    if b.len() < 128 || le16(b, 64) != 65 {
        return Err(bad("smb2_negotiate_response", "invalid fixed response"));
    }
    let revision = le16(b, 68);
    let offset = usize::from(le16(b, 120));
    let length = le16(b, 122);
    let end = if length == 0 {
        128
    } else {
        let end = offset + usize::from(length);
        if offset < 128 || end > b.len() {
            return Err(bad(
                "smb2_security_buffer",
                "invalid security buffer extent",
            ));
        }
        end
    };
    let contexts = if revision == 0x0311 {
        contexts(b, start, end, le32(b, 124), le16(b, 70))?
    } else {
        Vec::new()
    };
    Ok(Negotiate {
        security_mode: le16(b, 66),
        capabilities: le32(b, 88),
        dialects: Dialects::Reply {
            revision,
            max_transact_size: le32(b, 92),
            max_read_size: le32(b, 96),
            max_write_size: le32(b, 100),
            security_buffer_length: length,
        },
        contexts,
    })
}

// Validate only the 3.1.1 context envelopes. Unknown values stay opaque.
fn contexts(
    b: &[u8],
    start: usize,
    minimum: usize,
    offset: u32,
    count: u16,
) -> Result<Vec<Context>> {
    if usize::from(count) > MAX_CONTEXTS {
        return Err(over_bound("smb2_contexts", MAX_CONTEXTS));
    }
    let mut at = offset as usize;
    let mut items = Vec::new();
    for _ in 0..count {
        if at < minimum || at % 8 != 0 || at > b.len() - 8 {
            return Err(bad("smb2_contexts", "invalid context header offset"));
        }
        let end = at + 8 + usize::from(le16(b, at + 2));
        if end > b.len() {
            return Err(bad("smb2_contexts", "truncated context data"));
        }
        items.push(Context {
            kind: le16(b, at),
            wire: start + at..start + end,
        });
        at = end.next_multiple_of(8);
    }
    Ok(items)
}

impl Message {
    pub fn transform(&self) -> Option<Transform> {
        self.transform
    }

    /// Empty only for opaque transforms.
    pub fn commands(&self) -> &[Command] {
        &self.commands
    }

    pub fn json(&self) -> Json {
        if let Some(kind) = self.transform {
            let name = match kind {
                Transform::Encrypted => "encrypted",
                Transform::Compressed => "compressed",
            };
            return Json::object([
                ("scope", "transform_header_only".into()),
                ("decrypted_or_decompressed", false.into()),
                ("transform", name.into()),
            ]);
        }
        let first = &self.commands[0];
        let mut fields = first.header.fields();
        let compound = self.commands.len() > 1;
        let scope = if self.commands.iter().any(|c| c.negotiate.is_some()) {
            "smb2_headers_and_negotiate"
        } else if compound {
            "smb2_headers_only"
        } else {
            "first_smb2_header_only"
        };
        fields.extend([
            ("compound_tail_decoded", compound.into()),
            ("scope", scope.into()),
            (
                "commands",
                Json::array(self.commands.iter().map(Command::json)),
            ),
        ]);
        Json::object(fields)
    }
}

impl Header {
    fn fields(&self) -> Vec<(&'static str, Json)> {
        const NAMES: [&str; 19] = [
            "negotiate",
            "session_setup",
            "logoff",
            "tree_connect",
            "tree_disconnect",
            "create",
            "close",
            "flush",
            "read",
            "write",
            "lock",
            "ioctl",
            "cancel",
            "echo",
            "query_directory",
            "change_notify",
            "query_info",
            "set_info",
            "oplock_break",
        ];
        let name = match (self.command, self.target) {
            (0x13, Target::Async(_)) if self.status.is_some() => "server_to_client_notification",
            (command, _) => NAMES
                .get(usize::from(command))
                .copied()
                .unwrap_or("unknown"),
        };
        let mut fields = vec![
            ("command", self.command.into()),
            ("flags", self.flags.into()),
            ("message_id", Json::int(self.message_id)),
            ("session_id", Json::int(self.session_id)),
            ("next_command_offset", self.next_command_offset.into()),
            ("command_name", name.into()),
            ("response", self.status.is_some().into()),
            ("related_operations", (self.flags & 4 != 0).into()),
            ("signed_flag", (self.flags & 8 != 0).into()),
            ("credit_charge", self.credit_charge.into()),
        ];
        if let Some(status) = self.status {
            fields.push(("status", status.into()));
            fields.push(("credit_response", self.credits.into()));
        } else {
            fields.push(("credit_request", self.credits.into()));
        }
        fields.push(match self.target {
            Target::Tree(id) => ("tree_id", id.into()),
            Target::Async(id) => ("async_id", Json::int(id)),
        });
        fields
    }
}

impl Command {
    fn json(&self) -> Json {
        let mut fields = self.header.fields();
        fields.extend([
            ("start", Json::int(self.wire.start)),
            ("header_end", Json::int(self.wire.start + HEADER)),
            ("end", Json::int(self.wire.end)),
        ]);
        if let Some(n) = &self.negotiate {
            fields.push(("negotiate", n.json(self.wire.start)));
        }
        Json::object(fields)
    }
}

impl Negotiate {
    fn json(&self, start: usize) -> Json {
        let mut fields = vec![
            ("security_mode", self.security_mode.into()),
            ("signing_enabled", (self.security_mode & 1 != 0).into()),
            ("signing_required", (self.security_mode & 2 != 0).into()),
            ("capabilities", self.capabilities.into()),
            (
                "contexts",
                Json::array(self.contexts.iter().map(|c| {
                    Json::object([
                        ("type", c.kind.into()),
                        ("start", Json::int(c.wire.start)),
                        ("end", Json::int(c.wire.end)),
                    ])
                })),
            ),
        ];
        match &self.dialects {
            Dialects::Offered(values) => fields.extend([
                (
                    "dialects",
                    Json::array(values.iter().copied().map(Json::from)),
                ),
                ("dialects_start", Json::int(start + 100)),
                ("dialects_end", Json::int(start + 100 + 2 * values.len())),
            ]),
            Dialects::Reply {
                revision,
                max_transact_size,
                max_read_size,
                max_write_size,
                security_buffer_length,
            } => fields.extend([
                ("dialect_revision", (*revision).into()),
                ("dialect_revision_start", Json::int(start + 68)),
                ("wildcard_revision", (*revision == 0x02ff).into()),
                ("max_transact_size", (*max_transact_size).into()),
                ("max_read_size", (*max_read_size).into()),
                ("max_write_size", (*max_write_size).into()),
                ("security_buffer_length", (*security_buffer_length).into()),
            ]),
        }
        Json::object(fields)
    }
}
