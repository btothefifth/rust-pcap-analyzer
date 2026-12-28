//! Canonical little-endian, length-delimited codec. No unchecked input offsets.
//!
//! A persisted format names its error vocabulary once, as a [`Dialect`], and
//! reuses the encoder and decoder. The bytes written do not depend on the
//! dialect; only the fields of the errors do.
use crate::{Error, Result};
use std::marker::PhantomData;

/// The error vocabulary of one persisted format.
pub trait Dialect {
    /// Limit field for a length-delimited value that exceeds its bound.
    const BLOB: &'static str;
    /// Limit field for an offset that overflows.
    const OFFSET: &'static str;
    /// Field for a truncated record and for trailing bytes.
    const RECORD: &'static str;
    /// Field for a boolean that is neither 0 nor 1.
    const BOOLEAN: &'static str;
    /// Field for text that is not UTF-8.
    const TEXT: &'static str;
    /// The error for malformed bytes found at `offset` in the decoded slice.
    fn malformed(field: &'static str, offset: usize, detail: &'static str) -> Error;
}

pub struct Encoder<D>(pub Vec<u8>, PhantomData<fn() -> D>);
impl<D> Default for Encoder<D> {
    fn default() -> Self {
        Self(Vec::new(), PhantomData)
    }
}
impl<D> Encoder<D> {
    /// Continue encoding after bytes that were produced earlier.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes, PhantomData)
    }
}
impl<D: Dialect> Encoder<D> {
    pub fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    pub fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub fn i64(&mut self, v: i64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub fn i128(&mut self, v: i128) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub fn hash(&mut self, v: &[u8; 32]) {
        self.0.extend_from_slice(v);
    }
    pub fn bytes(&mut self, b: &[u8]) -> Result<()> {
        self.u32(u32::try_from(b.len()).map_err(|_| Error::limit(D::BLOB))?);
        self.0.extend_from_slice(b);
        Ok(())
    }
    pub fn text(&mut self, v: &str) -> Result<()> {
        self.bytes(v.as_bytes())
    }
    pub fn option_u32(&mut self, v: Option<u32>) {
        self.u8(u8::from(v.is_some()));
        if let Some(n) = v {
            self.u32(n);
        }
    }
    pub fn option_i64(&mut self, v: Option<i64>) {
        self.u8(u8::from(v.is_some()));
        if let Some(n) = v {
            self.i64(n);
        }
    }
    pub fn option_i128(&mut self, v: Option<i128>) {
        self.u8(u8::from(v.is_some()));
        if let Some(n) = v {
            self.i128(n);
        }
    }
}
pub struct Decoder<'a, D> {
    bytes: &'a [u8],
    at: usize,
    dialect: PhantomData<fn() -> D>,
}
impl<'a, D: Dialect> Decoder<'a, D> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            at: 0,
            dialect: PhantomData,
        }
    }
    /// Offset of the next unread byte.
    pub fn position(&self) -> usize {
        self.at
    }
    pub fn at_end(&self) -> bool {
        self.at == self.bytes.len()
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .at
            .checked_add(n)
            .ok_or_else(|| Error::limit(D::OFFSET))?;
        let out = self
            .bytes
            .get(self.at..end)
            .ok_or_else(|| D::malformed(D::RECORD, self.at, "truncated field"))?;
        self.at = end;
        Ok(out)
    }
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn boolean(&mut self) -> Result<bool> {
        let at = self.at;
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(D::malformed(D::BOOLEAN, at, "noncanonical boolean")),
        }
    }
    pub fn u16(&mut self) -> Result<u16> {
        let mut a = [0; 2];
        a.copy_from_slice(self.take(2)?);
        Ok(u16::from_le_bytes(a))
    }
    pub fn u32(&mut self) -> Result<u32> {
        let mut a = [0; 4];
        a.copy_from_slice(self.take(4)?);
        Ok(u32::from_le_bytes(a))
    }
    pub fn u64(&mut self) -> Result<u64> {
        let mut a = [0; 8];
        a.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(a))
    }
    pub fn i64(&mut self) -> Result<i64> {
        let mut a = [0; 8];
        a.copy_from_slice(self.take(8)?);
        Ok(i64::from_le_bytes(a))
    }
    pub fn i128(&mut self) -> Result<i128> {
        let mut a = [0; 16];
        a.copy_from_slice(self.take(16)?);
        Ok(i128::from_le_bytes(a))
    }
    pub fn hash(&mut self) -> Result<[u8; 32]> {
        let mut a = [0; 32];
        a.copy_from_slice(self.take(32)?);
        Ok(a)
    }
    pub fn bytes(&mut self, max: usize) -> Result<&'a [u8]> {
        let n = usize::try_from(self.u32()?).map_err(|_| Error::limit(D::BLOB))?;
        if n > max {
            return Err(Error::limit(D::BLOB));
        }
        self.take(n)
    }
    pub fn text(&mut self, max: usize) -> Result<String> {
        let at = self.at;
        std::str::from_utf8(self.bytes(max)?)
            .map(str::to_owned)
            .map_err(|_| D::malformed(D::TEXT, at, "invalid UTF-8"))
    }
    pub fn option_u32(&mut self) -> Result<Option<u32>> {
        if self.boolean()? {
            Ok(Some(self.u32()?))
        } else {
            Ok(None)
        }
    }
    pub fn option_i64(&mut self) -> Result<Option<i64>> {
        if self.boolean()? {
            Ok(Some(self.i64()?))
        } else {
            Ok(None)
        }
    }
    pub fn option_i128(&mut self) -> Result<Option<i128>> {
        if self.boolean()? {
            Ok(Some(self.i128()?))
        } else {
            Ok(None)
        }
    }
    pub fn finish(self) -> Result<()> {
        if self.at_end() {
            Ok(())
        } else {
            Err(D::malformed(D::RECORD, self.at, "trailing bytes"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ErrorCode;

    struct Sample;
    impl Dialect for Sample {
        const BLOB: &'static str = "sample_blob";
        const OFFSET: &'static str = "sample_offset";
        const RECORD: &'static str = "sample_record";
        const BOOLEAN: &'static str = "sample_bool";
        const TEXT: &'static str = "sample_text";
        fn malformed(field: &'static str, offset: usize, detail: &'static str) -> Error {
            Error::new(ErrorCode::InvalidIndex, offset as u64, field, detail)
        }
    }
    type Enc = Encoder<Sample>;
    type Dec<'a> = Decoder<'a, Sample>;

    #[test]
    fn every_field_kind_round_trips_and_the_layout_is_little_endian() {
        let mut e = Enc::default();
        e.u8(0xab);
        e.u16(0x0102);
        e.u32(0x0304_0506);
        e.u64(u64::MAX - 1);
        e.i64(-2);
        e.i128(i128::MIN);
        e.hash(&[9; 32]);
        e.bytes(b"xyz").unwrap();
        e.text("\u{e9}").unwrap();
        e.option_u32(Some(7));
        e.option_u32(None);
        e.option_i64(Some(-7));
        e.option_i64(None);
        e.option_i128(Some(1));
        e.option_i128(None);
        assert_eq!(&e.0[..7], &[0xab, 0x02, 0x01, 0x06, 0x05, 0x04, 0x03]);

        let mut d = Dec::new(&e.0);
        assert_eq!(d.u8().unwrap(), 0xab);
        assert_eq!(d.u16().unwrap(), 0x0102);
        assert_eq!(d.u32().unwrap(), 0x0304_0506);
        assert_eq!(d.u64().unwrap(), u64::MAX - 1);
        assert_eq!(d.i64().unwrap(), -2);
        assert_eq!(d.i128().unwrap(), i128::MIN);
        assert_eq!(d.hash().unwrap(), [9; 32]);
        assert_eq!(d.bytes(3).unwrap(), b"xyz");
        assert_eq!(d.text(2).unwrap(), "\u{e9}");
        assert_eq!(d.option_u32().unwrap(), Some(7));
        assert_eq!(d.option_u32().unwrap(), None);
        assert_eq!(d.option_i64().unwrap(), Some(-7));
        assert_eq!(d.option_i64().unwrap(), None);
        assert_eq!(d.option_i128().unwrap(), Some(1));
        assert_eq!(d.option_i128().unwrap(), None);
        assert_eq!(d.position(), e.0.len());
        d.finish().unwrap();
    }

    #[test]
    fn from_bytes_appends_to_an_earlier_encoding() {
        let mut e = Enc::from_bytes(vec![1, 2]);
        e.u8(3);
        assert_eq!(e.0, [1, 2, 3]);
    }

    #[test]
    fn truncation_and_trailing_bytes_use_the_dialect_record_field() {
        let mut d = Dec::new(&[1, 2, 3]);
        assert_eq!(d.u8().unwrap(), 1);
        let error = d.u32().unwrap_err();
        assert_eq!(
            (error.code, error.offset, error.field, error.detail.as_str()),
            (
                ErrorCode::InvalidIndex,
                1,
                "sample_record",
                "truncated field"
            )
        );
        // A failed read consumes nothing.
        assert_eq!(d.position(), 1);
        let error = d.finish().unwrap_err();
        assert_eq!(
            (error.offset, error.field, error.detail.as_str()),
            (1, "sample_record", "trailing bytes")
        );
    }

    #[test]
    fn a_length_prefix_is_checked_against_the_bound_before_any_byte_is_taken() {
        let mut e = Enc::default();
        e.bytes(b"abcd").unwrap();
        let mut d = Dec::new(&e.0);
        let error = d.bytes(3).unwrap_err();
        assert_eq!(
            (error.code, error.field),
            (ErrorCode::LimitExceeded, "sample_blob")
        );
        // A declared length beyond the input is truncation, not an allocation.
        let mut d = Dec::new(&[0xff, 0xff, 0xff, 0x7f, 0]);
        assert_eq!(d.bytes(usize::MAX).unwrap_err().field, "sample_record");
    }

    #[test]
    fn noncanonical_booleans_and_invalid_text_are_rejected_at_their_offset() {
        let mut d = Dec::new(&[0, 1, 2]);
        assert!(!d.boolean().unwrap());
        assert!(d.boolean().unwrap());
        let error = d.boolean().unwrap_err();
        assert_eq!(
            (error.offset, error.field, error.detail.as_str()),
            (2, "sample_bool", "noncanonical boolean")
        );
        let mut d = Dec::new(&[2, 1, 0, 0, 0, 0xff]);
        assert_eq!(d.option_u32().unwrap_err().field, "sample_bool");
        let mut d = Dec::new(&[9, 1, 0, 0, 0, 0xff]);
        d.u8().unwrap();
        let error = d.text(8).unwrap_err();
        assert_eq!(
            (error.offset, error.field, error.detail.as_str()),
            (1, "sample_text", "invalid UTF-8")
        );
    }
}
