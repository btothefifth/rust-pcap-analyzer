//! A forward-only, bounds-checked cursor over one unit's bytes.
//!
//! Every read either returns the requested bytes or a [`Short`] naming the
//! offset and the number of bytes that were needed. Nothing panics on short
//! input and nothing reads past the slice it was given.

/// A read needed `need` bytes at offset `at` and the unit ended first.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Short {
    pub at: usize,
    pub need: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    /// Offset of the next unread byte, relative to the start of the unit.
    pub fn position(&self) -> usize {
        self.at
    }

    pub fn remaining(&self) -> usize {
        self.bytes.len() - self.at
    }

    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// The unread bytes, without consuming them.
    pub fn rest(&self) -> &'a [u8] {
        &self.bytes[self.at..]
    }

    /// The next `n` bytes, without consuming them.
    pub fn peek(&self, n: usize) -> Result<&'a [u8], Short> {
        self.at
            .checked_add(n)
            .and_then(|end| self.bytes.get(self.at..end))
            .ok_or(Short {
                at: self.at,
                need: n,
            })
    }

    /// Consume and return the next `n` bytes.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], Short> {
        let taken = self.peek(n)?;
        self.at += n;
        Ok(taken)
    }

    pub fn skip(&mut self, n: usize) -> Result<(), Short> {
        self.take(n).map(|_| ())
    }

    pub fn u8(&mut self) -> Result<u8, Short> {
        Ok(self.take(1)?[0])
    }

    pub fn be16(&mut self) -> Result<u16, Short> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub fn le16(&mut self) -> Result<u16, Short> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
}

#[cfg(test)]
mod tests {
    use super::{Reader, Short};

    #[test]
    fn reads_are_checked_and_never_advance_past_the_unit() {
        let mut r = Reader::new(&[1, 2, 3, 4, 5]);
        assert_eq!(r.u8(), Ok(1));
        assert_eq!(r.be16(), Ok(0x0203));
        assert_eq!(r.position(), 3);
        assert_eq!(r.le16(), Ok(0x0504));
        assert!(r.is_empty());
        assert_eq!(r.u8(), Err(Short { at: 5, need: 1 }));
        assert_eq!(r.position(), 5);
        let mut r = Reader::new(&[9, 8]);
        assert_eq!(r.take(3), Err(Short { at: 0, need: 3 }));
        assert_eq!(
            r.peek(usize::MAX),
            Err(Short {
                at: 0,
                need: usize::MAX
            })
        );
        assert_eq!(r.rest(), &[9, 8]);
    }
}
