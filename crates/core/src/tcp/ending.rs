//! How a TCP connection ended, as far as its packets show it. Nothing else is an end: not
//! silence, and not the last packet of a file, of a part or of the recording.
use crate::codec::{Decoder, Dialect, Encoder};
use crate::wire::TcpHeader;
use crate::Result;

/// The end that the packets show.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum End {
    /// Each side said that nothing more comes from it.
    Closed,
    /// One side broke it off, exactly where its bytes had ended.
    Reset,
    /// One side broke it off, and had sent bytes before that the capture does not have. Or its
    /// reset has a number that is not where its bytes had ended, or it went on after that. The
    /// other side can have ignored such a reset, but nothing after a reset is counted to the
    /// connection.
    AfterLoss,
}

impl End {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Reset => "reset",
            Self::AfterLoss => "reset_after_loss",
        }
    }
}

/// A number further than this from where a side had come to is not one of its stream.
const NEAR: u32 = 1 << 20;

/// Whether `a` comes after `b`. Half of all sequence numbers do.
fn after(a: u32, b: u32) -> bool {
    a.wrapping_sub(b) as i32 > 0
}

#[derive(Clone, Copy, Debug, Default)]
struct Side {
    /// The furthest number of its stream: what it sent, or what the other side had got.
    end: Option<u32>,
    /// The number after its FIN.
    fin: Option<u32>,
    /// The number of its RST, if none of its packets came after that.
    reset: Option<u32>,
}

impl Side {
    fn reached(&mut self, number: u32) {
        if self.end.is_none_or(|end| after(number, end)) {
            self.end = Some(number);
        }
    }
}

/// Follows a connection to its end. It needs every packet of it, in the order of the capture.
///
/// Whatever is not clear is no end: a request then waits, and is not called unanswered.
#[derive(Clone, Debug, Default)]
pub struct Ending {
    sides: [Side; 2],
    first: [Option<u32>; 2],
    /// Whether any packet was a reset.
    broken: bool,
}

impl Ending {
    /// The next packet, from this direction.
    pub fn push(&mut self, direction: usize, header: &TcpHeader) {
        let at = direction.min(1);
        let (syn, fin) = (header.flags & 2 != 0, header.flags & 1 != 0);
        let Some(length) = header.payload_len.and_then(|n| u32::try_from(n).ok()) else {
            return self.skip();
        };
        if header.flags & 4 != 0 {
            // It can also be the answer to a packet of an older connection.
            self.sides[at].reset = Some(header.sequence);
            self.broken = true;
            return;
        }
        if syn {
            if self.first[at].is_some_and(|first| first != header.sequence) {
                // Another connection. What the packets so far showed is not about that.
                *self = Self::default();
            }
            self.first[at] = Some(header.sequence);
        }
        let data = header.sequence.wrapping_add(u32::from(syn));
        let end = data.wrapping_add(length).wrapping_add(u32::from(fin));
        let side = &mut self.sides[at];
        side.reset = None;
        side.reached(end);
        if fin {
            side.fin = Some(end);
        }
        if header.flags & 0x10 != 0 {
            self.sides[1 - at].reached(header.acknowledgement);
        }
    }

    /// The next packet cannot be read. Any side can have sent it, and go on.
    pub fn skip(&mut self) {
        self.sides.iter_mut().for_each(|side| side.reset = None);
    }

    /// The end, if the packets so far show one.
    pub fn end(&self) -> Option<End> {
        // Nothing of a side can come after its FIN. If something did, one of the two is wrong.
        let finished = |side: &Side| side.fin.is_some() && side.fin == side.end;
        if self.sides.iter().all(finished) {
            return Some(End::Closed);
        }
        let resets = self.sides.iter().filter_map(|side| {
            let (reset, end) = (side.reset?, side.end?);
            if reset == end {
                return Some(End::Reset);
            }
            (after(reset, end) && reset.wrapping_sub(end) <= NEAR).then_some(End::AfterLoss)
        });
        // If one of them lacks bytes, it does not matter what the other one says.
        let end = resets.max_by_key(|end| *end == End::AfterLoss);
        end.or(self.broken.then_some(End::AfterLoss))
    }

    /// What matters for the packets to come.
    pub fn save<D: Dialect>(&self, out: &mut Encoder<D>) {
        for side in &self.sides {
            for number in [side.end, side.fin, side.reset] {
                out.option_u32(number);
            }
        }
        self.first.iter().for_each(|n| out.option_u32(*n));
        out.u8(u8::from(self.broken));
    }

    pub fn load<D: Dialect>(from: &mut Decoder<'_, D>) -> Result<Self> {
        let mut ending = Self::default();
        for side in &mut ending.sides {
            *side = Side {
                end: from.option_u32()?,
                fin: from.option_u32()?,
                reset: from.option_u32()?,
            };
        }
        for first in &mut ending.first {
            *first = from.option_u32()?;
        }
        ending.broken = from.boolean()?;
        Ok(ending)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec;
    use crate::wire::Endpoint;
    use crate::{Error, ErrorCode};

    const SYN: u8 = 2;
    const FIN: u8 = 1;
    const RST: u8 = 4;
    const ACK: u8 = 16;

    /// Direction, flags, sequence, acknowledgement and length of each packet.
    type Packet = (usize, u8, u32, u32, usize);

    fn read(packets: &[Packet]) -> Ending {
        go_on(Ending::default(), packets)
    }

    fn go_on(mut ending: Ending, packets: &[Packet]) -> Ending {
        let end = Endpoint {
            address: [192, 0, 2, 1].into(),
            port: 502,
        };
        for &(at, flags, sequence, acknowledgement, length) in packets {
            let header = TcpHeader {
                source: end,
                destination: end,
                sequence,
                acknowledgement,
                flags,
                payload_len: Some(length),
            };
            ending.push(at, &header);
        }
        ending
    }

    /// Both sides open, and the first one sends twelve bytes that the other one gets.
    const TALK: [Packet; 5] = [
        (0, SYN, 99, 0, 0),
        (1, SYN | ACK, 199, 100, 0),
        (0, ACK, 100, 200, 0),
        (0, ACK, 100, 200, 12),
        (1, ACK, 200, 112, 0),
    ];

    fn end(more: &[Packet]) -> Option<End> {
        read(&[&TALK[..], more].concat()).end()
    }

    #[test]
    fn a_connection_ends_when_both_sides_closed_it() {
        let [client, server] = [(0, FIN | ACK, 112, 200, 0), (1, FIN | ACK, 200, 113, 0)];
        assert_eq!(end(&[]), None);
        assert_eq!(end(&[client]), None);
        assert_eq!(end(&[server]), None);
        assert_eq!(end(&[client, server]), Some(End::Closed));
        assert_eq!(
            end(&[client, server, (0, ACK, 113, 201, 0)]),
            Some(End::Closed)
        );
        // Bytes after a FIN contradict it.
        assert_eq!(end(&[client, server, (1, ACK, 201, 113, 9)]), None);
        // Across the point where the numbers begin again.
        let far = u32::MAX - 3;
        let wrapped = [
            (0, ACK, far, 7, 12),
            (0, FIN | ACK, 8, 7, 0),
            (1, FIN | ACK, 7, 9, 0),
        ];
        assert_eq!(read(&wrapped).end(), Some(End::Closed));
    }

    #[test]
    fn a_reset_counts_only_where_the_bytes_of_its_sender_ended() {
        assert_eq!(end(&[(0, RST | ACK, 112, 200, 0)]), Some(End::Reset));
        assert_eq!(end(&[(1, RST, 200, 0, 0)]), Some(End::Reset));
        // It had sent something that the capture does not have.
        assert_eq!(end(&[(1, RST, 211, 0, 0)]), Some(End::AfterLoss));
        let both = [(1, RST, 211, 0, 0), (0, RST, 112, 0, 0)];
        assert_eq!(end(&both), Some(End::AfterLoss));
        // The answer to a packet of another connection. Nobody follows this one any more, and it
        // can go on.
        for sequence in [0, 150, 199, 200 + (1 << 21), 1 << 31] {
            let stray = (1, RST, sequence, 0, 0);
            assert_eq!(end(&[stray]), Some(End::AfterLoss), "{sequence}");
        }
        // Its sender goes on.
        let on = [(1, RST, 200, 0, 0), (1, ACK, 200, 112, 0)];
        assert_eq!(end(&on), Some(End::AfterLoss));
        // The other side did not know of it yet.
        let crossed = [(1, RST, 200, 0, 0), (0, ACK, 112, 200, 12)];
        assert_eq!(end(&crossed), Some(End::Reset));
        // Nobody can read the last packet, so any side can have gone on.
        let mut ending = read(&[&TALK[..], &[(1, RST, 200, 0, 0)]].concat());
        ending.skip();
        assert_eq!(ending.end(), Some(End::AfterLoss));
        assert_eq!(read(&[(1, RST, 200, 0, 0)]).end(), Some(End::AfterLoss));
    }

    #[test]
    fn another_connection_with_the_same_addresses_has_an_end_of_its_own() {
        let closed = [(0, FIN | ACK, 112, 200, 0), (1, FIN | ACK, 200, 113, 0)];
        let again = [&closed[..], &[(0, SYN, 5000, 0, 0)]].concat();
        assert_eq!(end(&again), None);
        // The same first packet once more changes nothing.
        let again = [&closed[..], &[(0, SYN, 99, 0, 0)]].concat();
        assert_eq!(end(&again), Some(End::Closed));
    }

    #[test]
    fn a_saved_state_goes_on_as_if_nothing_had_happened() {
        struct Words;
        impl Dialect for Words {
            const BLOB: &'static str = "test";
            const OFFSET: &'static str = "test";
            const RECORD: &'static str = "test";
            const BOOLEAN: &'static str = "test";
            const TEXT: &'static str = "test";
            fn malformed(field: &'static str, offset: usize, detail: &'static str) -> Error {
                Error::new(ErrorCode::InvalidIndex, offset as u64, field, detail)
            }
        }
        let ends = [
            (0, FIN | ACK, 112, 200, 0),
            (1, RST, 211, 0, 0),
            (1, FIN | ACK, 200, 113, 0),
        ];
        let all = [&TALK[..], &ends].concat();
        for cut in 0..=all.len() {
            let mut out = codec::Encoder::<Words>::default();
            read(&all[..cut]).save(&mut out);
            let mut from = codec::Decoder::<Words>::new(&out.0);
            let loaded = Ending::load(&mut from).unwrap();
            from.finish().unwrap();
            let end = go_on(loaded, &all[cut..]).end();
            assert_eq!(end, read(&all).end(), "{cut}");
        }
    }
}
