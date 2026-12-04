//! The one reader of DNP3 Group 70 (qualifier 0x5B) file-object layouts.
//!
//! Each object is the length-prefixed body of one Group 70 variation. This module
//! checks its fixed header and exact filename range once; the semantic report
//! (`objects`), the depth report (`depth`) and the file-transfer reconciliation
//! (`file`) render the same [`FileObject`] in their own vocabularies.
use std::ops::Range;

/// A parsed Group 70 object body. Ranges are relative to the body.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum FileObject {
    /// Variation 2, authentication: credentials stay opaque.
    Authentication,
    /// Variation 3, file command.
    Command {
        name: Range<usize>,
        creation_ms: u64,
        permissions: u16,
        auth_key: Range<usize>,
        file_size: u32,
        mode: u16,
        maximum_block_size: u16,
        request_id: u16,
    },
    /// Variation 4, file command status.
    CommandStatus {
        handle: u32,
        file_size: u32,
        maximum_block_size: u16,
        request_id: u16,
        status: u8,
        text: Range<usize>,
    },
    /// Variation 5, file transport (one block of content).
    Transport {
        handle: u32,
        block: u32,
        content: Range<usize>,
    },
    /// Variation 6, file transport status.
    TransportStatus {
        handle: u32,
        block: u32,
        status: u8,
        text: Range<usize>,
    },
    /// Variation 7, file descriptor.
    Descriptor {
        name: Range<usize>,
        file_type: u16,
        file_size: u32,
        creation_ms: u64,
        permissions: u16,
        request_id: u16,
    },
    /// Variation 8, file specification string.
    Specification { bytes: Range<usize> },
}

/// Why a body is not a Group 70 object of its variation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FileObjectError {
    /// Shorter than the variation's fixed header (`minimum` bytes).
    Short { minimum: usize },
    /// The filename offset is not the fixed header length, or the name does
    /// not end exactly at the end of the body.
    NameRange,
    /// A variation outside 2-8.
    Variation,
}

/// Field offsets within each variation's fixed header, shared by the parser
/// and by the renderers that cite a field's bytes.
pub(crate) mod layout {
    use std::ops::Range;
    pub(crate) mod command {
        use super::Range;
        pub(crate) const NAME_OFFSET: Range<usize> = 0..2;
        pub(crate) const NAME_LENGTH: Range<usize> = 2..4;
        pub(crate) const CREATION: Range<usize> = 4..10;
        pub(crate) const PERMISSIONS: Range<usize> = 10..12;
        pub(crate) const AUTH_KEY: Range<usize> = 12..16;
        pub(crate) const FILE_SIZE: Range<usize> = 16..20;
        pub(crate) const MODE: Range<usize> = 20..22;
        pub(crate) const MAXIMUM_BLOCK: Range<usize> = 22..24;
        pub(crate) const REQUEST_ID: Range<usize> = 24..26;
        pub(crate) const HEADER: usize = 26;
    }
    pub(crate) mod command_status {
        use super::Range;
        pub(crate) const HANDLE: Range<usize> = 0..4;
        pub(crate) const FILE_SIZE: Range<usize> = 4..8;
        pub(crate) const MAXIMUM_BLOCK: Range<usize> = 8..10;
        pub(crate) const REQUEST_ID: Range<usize> = 10..12;
        pub(crate) const STATUS: Range<usize> = 12..13;
        pub(crate) const HEADER: usize = 13;
    }
    pub(crate) mod transport {
        use super::Range;
        pub(crate) const HANDLE: Range<usize> = 0..4;
        pub(crate) const BLOCK: Range<usize> = 4..8;
        pub(crate) const HEADER: usize = 8;
    }
    pub(crate) mod transport_status {
        use super::Range;
        pub(crate) const HANDLE: Range<usize> = 0..4;
        pub(crate) const BLOCK: Range<usize> = 4..8;
        pub(crate) const STATUS: Range<usize> = 8..9;
        pub(crate) const HEADER: usize = 9;
    }
    pub(crate) mod descriptor {
        use super::Range;
        pub(crate) const NAME_OFFSET: Range<usize> = 0..2;
        pub(crate) const NAME_LENGTH: Range<usize> = 2..4;
        pub(crate) const FILE_TYPE: Range<usize> = 4..6;
        pub(crate) const FILE_SIZE: Range<usize> = 6..10;
        pub(crate) const CREATION: Range<usize> = 10..16;
        pub(crate) const PERMISSIONS: Range<usize> = 16..18;
        pub(crate) const REQUEST_ID: Range<usize> = 18..20;
        pub(crate) const HEADER: usize = 20;
    }
}

/// The fixed header length of a variation, before any variable tail.
pub(crate) fn fixed_length(variation: u8) -> Option<usize> {
    use layout::*;
    Some(match variation {
        2 | 8 => 0,
        3 => command::HEADER,
        4 => command_status::HEADER,
        5 => transport::HEADER,
        6 => transport_status::HEADER,
        7 => descriptor::HEADER,
        _ => return None,
    })
}

/// A little-endian unsigned integer of up to eight bytes.
fn le(b: &[u8], at: Range<usize>) -> u64 {
    b[at]
        .iter()
        .rev()
        .fold(0, |value, byte| (value << 8) | u64::from(*byte))
}
fn le16(b: &[u8], at: Range<usize>) -> u16 {
    le(b, at) as u16
}
fn le32(b: &[u8], at: Range<usize>) -> u32 {
    le(b, at) as u32
}

/// The exact filename range: it starts at the end of the fixed header and
/// ends at the end of the body.
fn name(
    b: &[u8],
    offset: Range<usize>,
    length: Range<usize>,
    header: usize,
) -> Result<Range<usize>, FileObjectError> {
    let start = usize::from(le16(b, offset));
    let length = usize::from(le16(b, length));
    match start.checked_add(length) {
        Some(end) if start == header && end == b.len() => Ok(start..end),
        _ => Err(FileObjectError::NameRange),
    }
}

/// Parse one Group 70 object body of `variation`.
pub(crate) fn parse(variation: u8, b: &[u8]) -> Result<FileObject, FileObjectError> {
    use layout::*;
    let minimum = fixed_length(variation).ok_or(FileObjectError::Variation)?;
    if b.len() < minimum {
        return Err(FileObjectError::Short { minimum });
    }
    Ok(match variation {
        2 => FileObject::Authentication,
        3 => FileObject::Command {
            name: name(
                b,
                command::NAME_OFFSET,
                command::NAME_LENGTH,
                command::HEADER,
            )?,
            creation_ms: le(b, command::CREATION),
            permissions: le16(b, command::PERMISSIONS),
            auth_key: command::AUTH_KEY,
            file_size: le32(b, command::FILE_SIZE),
            mode: le16(b, command::MODE),
            maximum_block_size: le16(b, command::MAXIMUM_BLOCK),
            request_id: le16(b, command::REQUEST_ID),
        },
        4 => FileObject::CommandStatus {
            handle: le32(b, command_status::HANDLE),
            file_size: le32(b, command_status::FILE_SIZE),
            maximum_block_size: le16(b, command_status::MAXIMUM_BLOCK),
            request_id: le16(b, command_status::REQUEST_ID),
            status: b[command_status::STATUS.start],
            text: command_status::HEADER..b.len(),
        },
        5 => FileObject::Transport {
            handle: le32(b, transport::HANDLE),
            block: le32(b, transport::BLOCK),
            content: transport::HEADER..b.len(),
        },
        6 => FileObject::TransportStatus {
            handle: le32(b, transport_status::HANDLE),
            block: le32(b, transport_status::BLOCK),
            status: b[transport_status::STATUS.start],
            text: transport_status::HEADER..b.len(),
        },
        7 => FileObject::Descriptor {
            name: name(
                b,
                descriptor::NAME_OFFSET,
                descriptor::NAME_LENGTH,
                descriptor::HEADER,
            )?,
            file_type: le16(b, descriptor::FILE_TYPE),
            file_size: le32(b, descriptor::FILE_SIZE),
            creation_ms: le(b, descriptor::CREATION),
            permissions: le16(b, descriptor::PERMISSIONS),
            request_id: le16(b, descriptor::REQUEST_ID),
        },
        8 => FileObject::Specification { bytes: 0..b.len() },
        _ => unreachable!("fixed_length admits 2-8 only"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_name_range_must_follow_the_header_and_end_the_body() {
        let mut command = vec![0; 26];
        command[0] = 26;
        assert!(
            matches!(parse(3, &command), Ok(FileObject::Command { name, .. }) if name == (26..26))
        );
        command[2] = 1;
        assert_eq!(parse(3, &command), Err(FileObjectError::NameRange));
        command.push(b'x');
        assert!(
            matches!(parse(3, &command), Ok(FileObject::Command { name, .. }) if name == (26..27))
        );
        command[0] = 25;
        assert_eq!(parse(3, &command), Err(FileObjectError::NameRange));
        assert_eq!(
            parse(7, &[0; 19]),
            Err(FileObjectError::Short { minimum: 20 })
        );
        assert_eq!(parse(9, &[]), Err(FileObjectError::Variation));
        assert_eq!(
            parse(5, &[1, 0, 0, 0, 2, 0, 0, 0, 9]),
            Ok(FileObject::Transport {
                handle: 1,
                block: 2,
                content: 8..9,
            })
        );
    }
}
