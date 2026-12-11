//! Generation numbers are private file coordinates. A successful exclusive
//! link of the next file commits the entire operation. Orphaned temporary
//! files are never read. A token binds the record, position and bytes.
use super::*;
use pcap_evidence_core::sealed;

pub(super) struct Log {
    pub(super) dir: PathBuf,
    domain: Digest,
    bound: usize,
}

impl Log {
    pub(super) fn new(dir: PathBuf, kind: &[u8], id: &Digest, bound: usize) -> Self {
        Self {
            dir,
            domain: sealed::digest(&[b"pcap-evidence.native.v1\0", kind, id]),
            bound,
        }
    }

    fn slot(&self, n: u64) -> PathBuf {
        self.dir.join(format!("g{n:020}"))
    }

    // A log has no mutable head pointer. Probe the contiguous prefix in
    // logarithmic time, even when a caller keeps every previous generation.
    pub(super) fn last(&self) -> Result<u64> {
        let (mut low, mut high) = (0, 1u64);
        while self.slot(high).try_exists()? {
            low = high;
            high = high
                .checked_mul(2)
                .ok_or_else(|| Error::limit("native_generations"))?;
        }
        while high - low > 1 {
            let mid = low + (high - low) / 2;
            if self.slot(mid).try_exists()? {
                low = mid;
            } else {
                high = mid;
            }
        }
        Ok(low)
    }

    fn token(&self, n: u64, body: &[u8]) -> Token {
        Token(sealed::digest(&[&self.domain, &n.to_le_bytes(), body]))
    }

    pub(super) fn read(&self, n: u64) -> Result<Option<(Token, Vec<u8>)>> {
        if n == 0 {
            return Ok(None);
        }
        let limit = self
            .bound
            .checked_add(32)
            .ok_or_else(|| Error::limit("projection_bytes"))?;
        let mut bytes = publish::read_bounded(&self.slot(n), limit)?;
        let end = bytes
            .len()
            .checked_sub(32)
            .ok_or_else(|| bad("generation_seal"))?;
        let token = self.token(n, &bytes[..end]);
        if token.0 != bytes[end..] {
            return Err(bad("generation_seal"));
        }
        bytes.truncate(end);
        Ok(Some((token, bytes)))
    }

    pub(super) fn append(&self, last: u64, bytes: &[u8]) -> Result<Option<Token>> {
        if bytes.len() > self.bound {
            return Err(Error::limit("projection_bytes"));
        }
        let n = last
            .checked_add(1)
            .ok_or_else(|| Error::limit("native_generations"))?;
        let token = self.token(n, bytes);
        let publication = publish::write_new_with(&self.slot(n), bytes.len() as u64 + 32, |out| {
            out.write_all(bytes)?;
            out.write_all(&token.0)?;
            Ok(())
        });
        match publication {
            Ok(_) => Ok(Some(token)),
            Err(e) if e.code == ErrorCode::OutputExists => Ok(None),
            Err(e) => Err(e),
        }
    }
}
