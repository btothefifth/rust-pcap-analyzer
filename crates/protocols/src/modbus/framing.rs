//! Where the ADUs of one contiguous run of Modbus/TCP bytes lie. The snapshot
//! and the stream engine both frame a run here, so they find the same messages.
//!
//! A run that starts at its direction's first byte is framed by its length
//! fields alone, and its framing ends at the first header that breaks the MBAP
//! rules: nothing says where the next ADU would start. The same is true of a header
//! whose length goes on after the end of the run and is not that of its function:
//! other ADUs can lie in what it covers.
//!
//! Any other run starts at an unknown place, sometimes inside an ADU whose first
//! part was lost or preceded the capture. MBAP has no start marker or checksum,
//! so an ADU is looked for at every byte and accepted only on evidence that
//! register data rarely carries:
//!
//! - its header is valid, and its PDU has a supported function with the length and
//!   contents that function's grammar gives for the direction's role;
//! - the lengths from it on lead through valid headers to another such ADU, to the
//!   end of the run, or past eight headers.
//!
//! A run usually starts where an ADU does, so there the second is enough, and a
//! malformed PDU or another function is accepted. A run in which nothing meets
//! both, such as one that only carries a vendor's function, is read from the first
//! chain of three headers.
//!
//! The ADUs that follow an accepted one are framed by length again. Every message
//! of such a run keeps an unverified boundary, whichever way it was found.
//! [`Run::unread`] says whether some bytes of it may belong to a message that no
//! piece shows.
use super::{mbap, pdu, Role};
use crate::Framing;
use std::ops::Range;

/// One part of a run, as byte offsets into it. The pieces of a run cover it in
/// order without overlap, up to the end or to [`Piece::Lost`], which is last.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Piece {
    /// One complete ADU.
    Adu(Range<usize>),
    /// Bytes of an unverified run in which no ADU was recognized. They may hold
    /// part of any message, as the bytes lost before the run may.
    Skipped(Range<usize>),
    /// The run ends inside this header or ADU.
    Cut(Range<usize>),
    /// A header of a verified run breaks the MBAP rules, or has a length that its function
    /// cannot have. Framing ends.
    Lost(Range<usize>),
}

/// The issue for [`Piece::Skipped`].
pub const SKIPPED: &str = "modbus_bytes_skipped";
/// The issue for [`Piece::Lost`].
pub const LOST: &str = "modbus_framing_lost";
/// The issue for a [`Piece::Cut`] of `len` bytes.
pub fn cut_code(len: usize) -> &'static str {
    if len < UNIT_END {
        "truncated_modbus_mbap"
    } else {
        "truncated_modbus_adu"
    }
}

/// Valid headers in a row that are evidence enough of alignment. It bounds the
/// work done for each byte that looks like a header.
const FAR: usize = 8;
/// Valid headers in a row that a run without any fitting ADU is read from.
const CHAIN: usize = 3;
/// The bytes a header takes with its unit identifier. The function follows.
const UNIT_END: usize = mbap::HEADER_LEN + 1;

/// The pieces of one run, in order.
#[derive(Clone, Debug)]
pub struct Run<'a> {
    bytes: &'a [u8],
    role: Role,
    verified: bool,
    at: usize,
    /// `at` is where the previous ADU's length says the next one starts.
    aligned: bool,
    /// No ADU is recognized from `at` on, so the rest of the run is not searched
    /// again each time a chain of headers breaks.
    barren: bool,
    /// Where the last search began that left bytes unread.
    unread: Option<usize>,
    parses: usize,
}
impl<'a> Run<'a> {
    /// The run `bytes` of a direction with `role`. `verified` says that it
    /// starts at the direction's first byte.
    pub fn new(bytes: &'a [u8], role: Role, verified: bool) -> Self {
        Self {
            bytes,
            role,
            verified,
            at: 0,
            aligned: verified,
            barren: false,
            unread: None,
            parses: 0,
        }
    }
    /// Whether the pieces so far leave bytes that may be part of another message:
    /// bytes that were skipped, or a run whose first bytes only look like a header.
    pub fn unread(&self) -> bool {
        self.unread.is_some()
    }
    /// The last place in the run after which [`Run::unread`] became true.
    pub(crate) fn unread_at(&self) -> Option<usize> {
        self.unread
    }
    /// How many times the PDU grammar ran to recognize an ADU.
    pub(crate) fn pdu_parses(&self) -> usize {
        self.parses
    }
    fn piece(&mut self, end: usize, kind: fn(Range<usize>) -> Piece) -> Option<Piece> {
        let start = std::mem::replace(&mut self.at, end);
        Some(kind(start..end))
    }
    /// Whether an ADU starts at `at`, without knowing that one does.
    fn recognize(&mut self, at: usize) -> bool {
        let Framing::Unit { length } = mbap::frame(&self.bytes[at..]) else {
            return false;
        };
        let end = at + length;
        (at == 0 || self.fits(&self.bytes[at + UNIT_END..end])) && self.leads_on(end)
    }
    /// Whether the lengths from `at` on lead to an ADU that fits its function, to the
    /// end of the run or past [`FAR`] headers.
    fn leads_on(&mut self, at: usize) -> bool {
        let mut next = at;
        for _ in 0..FAR {
            let bytes = &self.bytes[next..];
            let Framing::Unit { length } = mbap::frame(bytes) else {
                break;
            };
            if self.fits(&bytes[UNIT_END..length]) {
                return true;
            }
            next += length;
        }
        self.headers(at).is_some()
    }
    /// How many ADUs in a row the lengths from `at` on pass, up to [`FAR`]. `None`
    /// when they lead to something that is not a header.
    fn headers(&self, mut at: usize) -> Option<usize> {
        for passed in 0..FAR {
            let bytes = &self.bytes[at..];
            match mbap::frame(bytes) {
                Framing::Unit { length } => at += length,
                Framing::NeedMore { .. } if starts_header(bytes) => return Some(passed),
                Framing::NeedMore { .. } | Framing::Invalid(_) => return None,
            }
        }
        Some(FAR)
    }
    /// Whether the complete ADU at `at` fits its function.
    fn fits_at(&mut self, at: usize) -> bool {
        let bytes = &self.bytes[at..];
        matches!(mbap::frame(bytes), Framing::Unit { length } if self.fits(&bytes[UNIT_END..length]))
    }
    /// Whether the PDU has a supported function and is complete for the role, or
    /// for either role when it is unknown.
    fn fits(&mut self, body: &'a [u8]) -> bool {
        let roles: &[Role] = match self.role {
            Role::Unknown => &[Role::Request, Role::Response],
            Role::Request => &[Role::Request],
            Role::Response => &[Role::Response],
        };
        pdu::supported(body)
            && roles.iter().any(|role| {
                self.parses += 1;
                pdu::parse(body, *role).is_ok_and(|pdu| pdu.complete())
            })
    }
    /// Whether the bytes from `at` to the end of the run can be the start of an
    /// ADU: a whole header, a supported function and too few bytes for its
    /// length.
    fn begins(&self, at: usize) -> bool {
        let bytes = &self.bytes[at..];
        let Framing::NeedMore { minimum_total } = mbap::frame(bytes) else {
            return false;
        };
        bytes.len() > UNIT_END
            && pdu::supported(&bytes[UNIT_END..])
            && self.goes_on(bytes, minimum_total)
    }
    /// Whether the ADU of `total` bytes that starts with `bytes` can have that size.
    fn goes_on(&self, bytes: &[u8], total: usize) -> bool {
        bytes.len() <= UNIT_END || pdu::begins(&bytes[UNIT_END..], total - UNIT_END, self.role)
    }
    /// Looks for an ADU from here on.
    fn search(&mut self) -> Option<Piece> {
        let end = self.bytes.len();
        let mut found = None;
        if !self.barren {
            found = (self.at..end).find(|at| self.recognize(*at));
            self.barren = found.is_none();
        }
        if self.barren {
            found = (self.at..end).find(|at| self.headers(*at) >= Some(CHAIN));
        }
        self.aligned = found.is_some();
        // Without a fitting grammar, a header where the run starts can also be data
        // of a message whose own header came before the run.
        if found != Some(self.at) || !self.fits_at(self.at) {
            self.unread = Some(self.at);
        }
        match found.or_else(|| (self.at..end).find(|at| self.begins(*at))) {
            Some(at) if at > self.at => self.piece(at, Piece::Skipped),
            Some(_) if self.aligned => self.next(),
            Some(_) => self.piece(end, Piece::Cut),
            None => self.piece(end, Piece::Skipped),
        }
    }
}
/// Whether bytes too few for the ADU they start can start one: a whole header,
/// which the caller has checked, or the first bytes of one.
fn starts_header(bytes: &[u8]) -> bool {
    bytes.len() >= mbap::HEADER_LEN || bytes.iter().skip(2).all(|byte| *byte == 0)
}
impl Iterator for Run<'_> {
    type Item = Piece;
    fn next(&mut self) -> Option<Piece> {
        let end = self.bytes.len();
        if self.at >= end {
            return None;
        }
        if self.aligned {
            let bytes = &self.bytes[self.at..];
            match mbap::frame(bytes) {
                Framing::Unit { length } => return self.piece(self.at + length, Piece::Adu),
                Framing::NeedMore { minimum_total }
                    if (self.verified || starts_header(bytes))
                        && self.goes_on(bytes, minimum_total) =>
                {
                    return self.piece(end, Piece::Cut);
                }
                _ if self.verified => return self.piece(end, Piece::Lost),
                _ => self.aligned = false,
            }
        }
        self.search()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_evidence_testkit::modbus::adu;
    use Piece::{Adu, Cut, Lost, Skipped};

    const READ: [u8; 5] = [3, 0, 8, 0, 1];
    const DATA: [u8; 4] = [3, 2, 0, 42];
    /// A function outside the supported subset.
    const VENDOR: [u8; 4] = [90, 0, 1, 2];

    fn pieces(bytes: &[u8], role: Role, verified: bool) -> Vec<Piece> {
        let found: Vec<_> = Run::new(bytes, role, verified).collect();
        // The pieces cover the run in order, whatever it holds.
        let mut at = 0;
        for piece in &found {
            let (Adu(r) | Skipped(r) | Cut(r) | Lost(r)) = piece;
            assert_eq!(r.start, at);
            assert!(r.end > r.start);
            at = r.end;
        }
        assert_eq!(at, bytes.len());
        found
    }

    #[test]
    fn a_verified_run_is_framed_by_length_and_stops_at_a_broken_header() {
        let read = adu(1, 1, &READ);
        let mut run = [read.clone(), read.clone()].concat();
        assert_eq!(pieces(&run, Role::Request, true), [Adu(0..12), Adu(12..24)]);
        // The next ADU is intact, but nothing in a verified run looks for it.
        run[14] = 1;
        run.extend_from_slice(&read);
        assert_eq!(
            pieces(&run, Role::Request, true),
            [Adu(0..12), Lost(12..36)]
        );
        // A shape the grammar rejects is still an ADU of a verified run.
        let odd = adu(1, 1, &[3, 9]);
        assert_eq!(pieces(&odd, Role::Request, true), [Adu(0..9)]);
        assert_eq!(pieces(&read[..5], Role::Request, true), [Cut(0..5)]);
    }

    #[test]
    fn a_run_that_starts_inside_an_adu_resumes_at_the_next_one() {
        let first = adu(7, 1, &[3, 6, 0, 1, 0, 2, 0, 3]);
        let second = adu(8, 1, &DATA);
        let run = [&first[9..], &second[..], &second[..]].concat();
        let start = first.len() - 9;
        assert_eq!(
            pieces(&run, Role::Response, false),
            [
                Skipped(0..start),
                Adu(start..start + 11),
                Adu(start + 11..start + 22)
            ]
        );
        // The same bytes do not fit the other role.
        assert_eq!(pieces(&run, Role::Request, false), [Skipped(0..start + 22)]);
        assert_eq!(pieces(&run, Role::Unknown, false).len(), 3);
    }

    #[test]
    fn register_values_that_look_like_a_header_are_not_a_message() {
        // Registers 0, 4 and 0x0102 read as an ADU of length 4 at byte 7, but no
        // header follows it.
        let values = [0, 0, 0, 4, 1, 1, 1, 7, 9, 9, 9, 9, 9, 9];
        let next = adu(3, 1, &DATA);
        let run = [&[0, 9][..], &values, &next].concat();
        assert_eq!(
            pieces(&run, Role::Response, false),
            [Skipped(0..16), Adu(16..27)]
        );
        // A header is not enough either: the PDU does not fit its function.
        let run = [&[7, 0, 9, 0, 0, 0, 4, 1, 3, 9, 9][..], &next].concat();
        assert_eq!(
            pieces(&run, Role::Response, false),
            [Skipped(0..11), Adu(11..22)]
        );
        // Status words that hold small numbers chain into several headers.
        let words = [2, 0, 2, 7, 1, 0, 2, 7, 0, 1, 1, 1].map(|word: u16| word.to_be_bytes());
        let run = [&words.concat()[..], &next].concat();
        assert_eq!(
            pieces(&run, Role::Response, false),
            [Skipped(0..24), Adu(24..35)]
        );
    }

    #[test]
    fn a_message_without_a_fitting_grammar_is_accepted_only_where_a_run_starts() {
        // A read of 147 registers, more than the protocol allows, and a function
        // outside the supported subset.
        for odd in [adu(1119, 255, &[4, 3, 132, 0, 147]), adu(5, 1, &VENDOR)] {
            let (n, read) = (odd.len(), adu(1, 1, &READ));
            assert_eq!(pieces(&odd, Role::Request, false), [Adu(0..n)]);
            // The ADUs after it are framed by length.
            let run = [&odd[..], &odd, &read, &odd].concat();
            assert_eq!(
                pieces(&run, Role::Request, false),
                [
                    Adu(0..n),
                    Adu(n..2 * n),
                    Adu(2 * n..2 * n + 12),
                    Adu(2 * n + 12..3 * n + 12)
                ]
            );
            let inside = [&[9][..], &odd, &odd, &read].concat();
            assert_eq!(
                pieces(&inside, Role::Request, false),
                [Skipped(0..2 * n + 1), Adu(2 * n + 1..2 * n + 13)]
            );
            // The lengths must lead on, however many headers they pass.
            let run = [&odd[..], &odd, &[9; 8]].concat();
            assert_eq!(pieces(&run, Role::Request, false), [Skipped(0..2 * n + 8)]);
        }
    }

    #[test]
    fn a_run_says_whether_some_of_its_bytes_may_belong_to_an_unseen_message() {
        let unread = |bytes: &[u8], verified| {
            let mut run = Run::new(bytes, Role::Request, verified);
            run.by_ref().for_each(drop);
            run.unread()
        };
        let read = adu(1, 1, &READ);
        assert!(!unread(&[&read[..], &read].concat(), false));
        assert!(!unread(&[&read[..], &read[..9]].concat(), false));
        assert!(unread(&[&[9][..], &read].concat(), false));
        // Registers of a write whose header came before the run. They read as the
        // start of an ADU, or as a complete one with another shape.
        let cut = [0, 5, 0, 0, 0, 100, 1, 16, 0, 1, 0, 2];
        assert_eq!(pieces(&cut, Role::Request, false), [Cut(0..12)]);
        assert!(unread(&cut, false));
        let whole = [0, 5, 0, 0, 0, 6, 1, 3, 0, 1, 0, 200];
        assert_eq!(pieces(&whole, Role::Request, false), [Adu(0..12)]);
        assert!(unread(&whole, false));
        // The first byte of a verified run is where a message starts.
        assert!(!unread(&cut, true) && !unread(&whole, true));
    }

    #[test]
    fn a_length_that_its_function_cannot_have_does_not_hold_what_follows() {
        // Both say more than the run has, but only the write can be that long.
        let read = adu(1, 1, &READ);
        let write = |count| adu(2, 1, &[&[16, 0, 8, 0, 9, count][..], &[7; 18]].concat());
        let mut wrong = read.clone();
        wrong[5] = 50;
        let run = [&read[..], &wrong, &read].concat();
        assert_eq!(
            pieces(&run, Role::Request, true),
            [Adu(0..12), Lost(12..36)]
        );
        assert_eq!(
            pieces(&run, Role::Request, false),
            [Adu(0..12), Skipped(12..24), Adu(24..36)]
        );
        // Without a role nobody knows what the function says.
        assert_eq!(pieces(&run, Role::Unknown, true), [Adu(0..12), Cut(12..36)]);
        for (count, last) in [(18, Cut(12..32)), (17, Lost(12..32))] {
            let run = [&read[..], &write(count)[..20]].concat();
            assert_eq!(pieces(&run, Role::Request, true), [Adu(0..12), last]);
        }
    }

    #[test]
    fn a_run_without_a_fitting_adu_is_searched_for_one_only_once() {
        // Chains of headers that keep breaking. The message at the end fits its
        // function but leads nowhere, so its parses count the searches.
        let links = 200;
        let broken = [255; 4];
        let chain = [&[0, 1, 0, 0, 0, 2, 1, 7].repeat(FAR + 1)[..], &broken].concat();
        let run = [&[255][..], &chain.repeat(links), &adu(1, 1, &READ), &broken].concat();
        let mut framed = Run::new(&run, Role::Request, false);
        let found = framed.by_ref().filter(|p| matches!(p, Adu(_))).count();
        assert_eq!(found, links * (FAR + 1));
        assert_eq!(framed.pdu_parses(), 1);
    }

    #[test]
    fn a_broken_header_in_an_unverified_run_does_not_end_it() {
        let read = adu(1, 1, &READ);
        let mut broken = read.clone();
        broken[2] = 7;
        let run = [&read[..], &broken, &read].concat();
        // The ADU before the broken header is not followed by one, so nothing
        // supports it.
        assert_eq!(
            pieces(&run, Role::Request, false),
            [Skipped(0..24), Adu(24..36)]
        );
        let run = [&read[..], &read, &broken, &read].concat();
        assert_eq!(
            pieces(&run, Role::Request, false),
            [Adu(0..12), Adu(12..24), Skipped(24..36), Adu(36..48)]
        );
    }

    #[test]
    fn the_end_of_an_unverified_run_is_cut_only_inside_a_plausible_adu() {
        let read = adu(1, 1, &READ);
        for cut in 1..read.len() {
            let run = [&read[..], &read[..cut]].concat();
            assert_eq!(
                pieces(&run, Role::Request, false),
                [Adu(0..12), Cut(12..12 + cut)],
                "{cut}"
            );
        }
        // Without an ADU before it, an incomplete one needs its function.
        assert_eq!(pieces(&read[..8], Role::Request, false), [Cut(0..8)]);
        assert_eq!(pieces(&read[..7], Role::Request, false), [Skipped(0..7)]);
        let run = [&[9, 9, 9][..], &read[..10]].concat();
        assert_eq!(
            pieces(&run, Role::Request, false),
            [Skipped(0..3), Cut(3..13)]
        );
        // A tail that cannot begin a header is not a cut one.
        let run = [&read[..], &[0, 2, 9]].concat();
        assert_eq!(pieces(&run, Role::Request, false), [Skipped(0..15)]);
    }
}
