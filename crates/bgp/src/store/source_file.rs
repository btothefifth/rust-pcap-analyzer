//! Fixed-snapshot reads of an MRT or BMP source file: admit a size, reserve it
//! fallibly, and never read an unbounded append stream. A one-byte probe
//! detects growth without growing the source buffer. These checks establish
//! byte consistency, not authenticity.
use pcap_evidence_core::{Error, ErrorCode, Result};
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::Path;

/// The source family a read belongs to, which names its error fields.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Family {
    Mrt,
    Bmp,
}

impl Family {
    fn input(self) -> &'static str {
        match self {
            Self::Mrt => "bgp_mrt_input",
            Self::Bmp => "bmp_input",
        }
    }
    fn allocation(self) -> &'static str {
        match self {
            Self::Mrt => "bgp_mrt_source_allocation",
            Self::Bmp => "bmp_source_allocation",
        }
    }
    fn source(self) -> &'static str {
        match self {
            Self::Mrt => "bgp_mrt_source",
            Self::Bmp => "bmp_source",
        }
    }
}

/// Read exactly `size` bytes and confirm the reader then ends.
pub(crate) fn read_snapshot(
    reader: &mut impl Read,
    size: usize,
    family: Family,
) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(size)
        .map_err(|_| Error::limit(family.allocation()))?;
    bytes.resize(size, 0);
    reader.read_exact(&mut bytes).map_err(|error| {
        if error.kind() == ErrorKind::UnexpectedEof {
            Error::new(
                ErrorCode::LengthMismatch,
                0,
                family.source(),
                "source became shorter than its admitted size",
            )
        } else {
            error.into()
        }
    })?;
    let mut probe = [0u8; 1];
    loop {
        match reader.read(&mut probe) {
            Ok(0) => return Ok(bytes),
            Ok(_) => {
                return Err(Error::new(
                    ErrorCode::LengthMismatch,
                    0,
                    family.source(),
                    "source grew beyond its admitted size",
                ));
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
    }
}

/// Read a regular, non-empty source file of at most `maximum` bytes within one
/// fixed metadata snapshot. No network access, implicit decompression, or
/// source mutation is performed.
pub(crate) fn read_source(path: &Path, maximum: u64, family: Family) -> Result<Vec<u8>> {
    if maximum == 0 || maximum > crate::budget::MAX_SOURCE_BYTES as u64 {
        return Err(Error::limit(family.input()));
    }
    let mut file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > maximum {
        return Err(Error::limit(family.input()));
    }
    let size = usize::try_from(metadata.len()).map_err(|_| Error::limit(family.input()))?;
    read_snapshot(&mut file, size, family)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Cursor};

    struct Growing {
        read_bytes: usize,
    }
    impl Read for Growing {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            out.fill(0x5a);
            self.read_bytes += out.len();
            Ok(out.len())
        }
    }

    #[test]
    fn growth_probe_never_reads_more_than_admitted_size_plus_one() {
        let mut reader = Growing { read_bytes: 0 };
        assert!(read_snapshot(&mut reader, 73, Family::Mrt).is_err());
        assert_eq!(reader.read_bytes, 74);
    }

    #[test]
    fn exact_source_is_preserved_and_short_source_is_rejected() {
        assert_eq!(
            read_snapshot(&mut Cursor::new(b"abc"), 3, Family::Mrt).unwrap(),
            b"abc"
        );
        let short = read_snapshot(&mut Cursor::new(b"ab"), 3, Family::Bmp).unwrap_err();
        assert_eq!(
            (short.code, short.field),
            (ErrorCode::LengthMismatch, "bmp_source")
        );
    }

    #[test]
    fn impossible_reservation_is_an_error_not_a_capacity_panic() {
        assert!(read_snapshot(&mut Cursor::new(b""), usize::MAX, Family::Bmp).is_err());
    }

    struct InterruptedProbe {
        data: Cursor<Vec<u8>>,
        interrupted: bool,
    }
    impl Read for InterruptedProbe {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if self.data.position() == self.data.get_ref().len() as u64 && !self.interrupted {
                self.interrupted = true;
                return Err(io::Error::from(ErrorKind::Interrupted));
            }
            self.data.read(out)
        }
    }

    #[test]
    fn interrupted_eof_probe_is_retried() {
        let mut reader = InterruptedProbe {
            data: Cursor::new(vec![1, 2]),
            interrupted: false,
        };
        assert_eq!(
            read_snapshot(&mut reader, 2, Family::Mrt).unwrap(),
            vec![1, 2]
        );
        assert!(reader.interrupted);
    }

    struct FailedProbe {
        data: Cursor<Vec<u8>>,
    }
    impl Read for FailedProbe {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if self.data.position() == self.data.get_ref().len() as u64 {
                return Err(io::Error::from(ErrorKind::PermissionDenied));
            }
            self.data.read(out)
        }
    }

    #[test]
    fn probe_io_failure_is_not_treated_as_eof() {
        let mut reader = FailedProbe {
            data: Cursor::new(vec![1, 2]),
        };
        assert!(read_snapshot(&mut reader, 2, Family::Mrt).is_err());
    }
}
