//! Where a long session can be divided without separating what belongs together.
//! The packets around a place decide, so a planner and an exporter agree on it.
use crate::{fragments, retrieval::Packet};
use pcap_evidence::engine::Config;
use pcap_evidence_core::{
    layers::{self, Decoded},
    wire::{self, Datagram},
    Result,
};
use pcap_evidence_protocols::continuity::{
    self,
    state::{malformed, Decoder, Encoder},
    Wire,
};
use pcap_evidence_protocols::ProtocolId;
use std::{net::IpAddr, sync::LazyLock};

/// The fewest packets a part shows on either side of its own.
pub(crate) const MARGIN: usize = 32;
/// How many more it may show to end where both directions are at rest.
const REACH: usize = 64;
/// How many packets on either side say whether a place is at rest.
const VIEW: usize = 32;
/// Every packet that can decide the edges next to a place lies within this distance.
pub(crate) const LOOK: usize = MARGIN + REACH + VIEW;

#[derive(Clone, Copy, Debug)]
enum Carries {
    Nothing,
    /// TCP payload, or a SYN or FIN. The end with the lower port answers the other.
    Segment {
        answer: bool,
        start: u32,
        end: u32,
    },
    Fragment(IpAddr, IpAddr, u32),
    Unknown,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Seen {
    pub time: Option<i128>,
    pub payload: u64,
    carries: Carries,
    /// Up to where the sender got the bytes of the other side, and whether the other
    /// side answers.
    got: Option<(bool, u32)>,
    syn: bool,
    /// Whether its payload is in the middle of a message, as far as one packet can show that.
    /// Not so in the first one after a pause.
    pub inside: bool,
}

/// The protocol that only one of these ports has.
pub(crate) fn wire_on(ports: [u16; 2]) -> Option<Wire> {
    static CONFIG: LazyLock<Config> = LazyLock::new(Config::default);
    let mut wires = ProtocolId::ALL.into_iter().filter_map(|protocol| {
        let own = CONFIG.ports(protocol);
        match ports.map(|port| own.contains(&port)) {
            [true, false] => Some(Wire::on(protocol, 0)),
            [false, true] => Some(Wire::on(protocol, 1)),
            _ => None,
        }
    });
    wires.next().filter(|_| wires.next().is_none())
}

/// The datagram of a packet, without the tunnels around it.
pub(crate) fn datagram(p: &Packet) -> Option<Datagram> {
    let mut d = fragments::decode(p, (p.interface.section, p.interface.interface))?;
    while let Ok(Some((Decoded::Ip(inner), _))) = layers::peel(&d) {
        d = inner;
    }
    Some(d)
}

impl Seen {
    pub(crate) const UNREAD: Self = Self {
        time: None,
        payload: 0,
        carries: Carries::Unknown,
        got: None,
        syn: false,
        inside: false,
    };

    /// A packet and its [`datagram`].
    pub(crate) fn new(p: &Packet, d: Option<&Datagram>) -> Self {
        let mut seen = Self {
            time: p.time.and_then(|t| t.unix_nanos().ok()),
            // Whatever a tunnel or a fragment carries counts whole.
            payload: p.data.len() as u64,
            ..Self::UNREAD
        };
        let Some(d) = d else {
            return seen;
        };
        let tcp = wire::tcp_header_observation(d).map(|tcp| tcp.header);
        let length = tcp.as_ref().and_then(|tcp| tcp.payload_len);
        if d.scope.tunnel.is_empty() {
            seen.payload = length.unwrap_or(d.payload.len()) as u64;
        }
        seen.got = tcp
            .as_ref()
            .filter(|tcp| tcp.flags & 0x10 != 0)
            .map(|tcp| (tcp.destination.port < tcp.source.port, tcp.acknowledgement));
        let protocol = tcp
            .as_ref()
            .and_then(|tcp| Some(wire_on([tcp.source.port, tcp.destination.port])?.protocol()));
        seen.syn = tcp.as_ref().is_some_and(|tcp| tcp.flags & 2 != 0);
        let bytes = length.and_then(|n| {
            let before = d.declared_payload_len.checked_sub(n)?;
            d.payload.data().get(before..)
        });
        seen.inside = bytes.is_some_and(|bytes| continuity::goes_on(bytes, protocol));
        seen.carries = match (&d.fragment, tcp, length) {
            (Some(f), ..) => Carries::Fragment(d.source, d.destination, f.id),
            (None, Some(tcp), Some(length)) => {
                let marks = u32::from(tcp.flags & 1) + u32::from((tcp.flags >> 1) & 1);
                match length as u32 + marks {
                    0 => Carries::Nothing,
                    n => Carries::Segment {
                        answer: tcp.source.port < tcp.destination.port,
                        start: tcp.sequence,
                        end: tcp.sequence.wrapping_add(n),
                    },
                }
            }
            _ => Carries::Unknown,
        };
        seen
    }
}

fn save_address(out: &mut Encoder, address: IpAddr) -> Result<()> {
    match address {
        IpAddr::V4(address) => out.bytes(&address.octets()),
        IpAddr::V6(address) => out.bytes(&address.octets()),
    }
}

fn load_address(from: &mut Decoder<'_>) -> Result<IpAddr> {
    let octets = from.bytes(16)?;
    if let Ok(four) = <[u8; 4]>::try_from(octets) {
        return Ok(four.into());
    }
    let sixteen = <[u8; 16]>::try_from(octets).map_err(|_| malformed("no address"))?;
    Ok(sixteen.into())
}

impl Seen {
    pub(crate) fn save(&self, out: &mut Encoder) -> Result<()> {
        out.option_i128(self.time);
        out.u64(self.payload);
        out.u8(u8::from(self.syn));
        out.u8(u8::from(self.inside));
        out.option_u32(self.got.map(|(_, to)| to));
        out.u8(u8::from(self.got.is_some_and(|(answer, _)| answer)));
        match self.carries {
            Carries::Nothing => out.u8(0),
            Carries::Unknown => out.u8(1),
            Carries::Segment { answer, start, end } => {
                out.u8(2);
                out.u8(u8::from(answer));
                out.u32(start);
                out.u32(end);
            }
            Carries::Fragment(source, destination, id) => {
                out.u8(3);
                save_address(out, source)?;
                save_address(out, destination)?;
                out.u32(id);
            }
        }
        Ok(())
    }

    pub(crate) fn load(from: &mut Decoder<'_>) -> Result<Self> {
        let (time, payload) = (from.option_i128()?, from.u64()?);
        let (syn, inside) = (from.boolean()?, from.boolean()?);
        let (to, answer) = (from.option_u32()?, from.boolean()?);
        let carries = match from.u8()? {
            0 => Carries::Nothing,
            1 => Carries::Unknown,
            2 => Carries::Segment {
                answer: from.boolean()?,
                start: from.u32()?,
                end: from.u32()?,
            },
            3 => Carries::Fragment(load_address(from)?, load_address(from)?, from.u32()?),
            _ => return Err(malformed("unknown kind of packet")),
        };
        Ok(Self {
            time,
            payload,
            carries,
            got: to.map(|to| (answer, to)),
            syn,
            inside,
        })
    }
}

/// Up to where one direction got before a place, and from where it goes on after it.
#[derive(Default)]
struct Direction {
    origin: Option<u32>,
    before: Option<i32>,
    after: Option<i32>,
    /// What the other side has got before the place.
    got: Option<u32>,
    /// [`Seen::inside`] of the packet with `after`.
    inside: bool,
}

/// 0 where something is known to lie on both sides of the place before packet `at`, or
/// nothing is known. 1 where every byte before it was sent before every byte after it,
/// none is missing between, and nobody has got a byte after it yet. 2 where also an answer
/// ends and a request follows. The ends of the session are at rest, but not a place inside
/// its handshake, because only the whole one says where both directions begin.
fn rest(packets: &[Seen], at: usize) -> u8 {
    if at == 0 || at >= packets.len() {
        return 1;
    }
    let near = at.saturating_sub(VIEW)..(at + VIEW).min(packets.len());
    if packets[at..near.end].iter().any(|p| p.syn) {
        return 0;
    }
    let mut directions = [Direction::default(), Direction::default()];
    let (mut last, mut next) = (None, None);
    for i in near.clone() {
        if let Some((answer, to)) = packets[i].got.filter(|_| i < at) {
            let got = &mut directions[usize::from(answer)].got;
            if got.is_none_or(|n| to.wrapping_sub(n) as i32 > 0) {
                *got = Some(to);
            }
        }
        match packets[i].carries {
            Carries::Nothing => {}
            Carries::Unknown => return 0,
            Carries::Fragment(from, to, id) => {
                let same = |p: &Seen| matches!(p.carries, Carries::Fragment(f, t, n) if (f, t, n) == (from, to, id));
                if i < at && packets[at..near.end].iter().any(same) {
                    return 0;
                }
            }
            Carries::Segment { answer, start, end } => {
                let side = &mut directions[usize::from(answer)];
                let origin = *side.origin.get_or_insert(start);
                let [start, end] = [start, end].map(|n| n.wrapping_sub(origin) as i32);
                if i < at {
                    side.before = Some(side.before.map_or(end, |n| n.max(end)));
                    last = Some(answer);
                } else {
                    if side.after.is_none_or(|n| start < n) {
                        side.after = Some(start);
                        side.inside = packets[i].inside;
                    }
                    next = next.or(Some(answer));
                }
            }
        }
    }
    let joined = |d: &Direction| {
        let got = d
            .got
            .zip(d.origin)
            .map(|(n, origin)| n.wrapping_sub(origin) as i32);
        let early = got.zip(d.after).is_some_and(|(got, after)| got > after);
        !early && (d.before.is_none() || d.after.is_none() || d.before == d.after)
    };
    // A message of several parts goes on after what looks like a whole answer.
    if !directions.iter().all(|d| joined(d) && !d.inside) {
        return 0;
    }
    1 + u8::from(last != Some(false) && next != Some(true))
}

fn best(packets: &[Seen], places: impl Iterator<Item = usize> + Clone) -> Option<usize> {
    let of = |least| places.clone().find(|&at| rest(packets, at) >= least);
    of(2).or_else(|| of(1))
}

/// Where a part ends that is full at `limit`, as late as possible.
pub(crate) fn cut(packets: &[Seen], start: usize, limit: usize) -> usize {
    let back = ((limit - start) / 4).min(256);
    best(packets, (limit - back..=limit).rev()).unwrap_or(limit)
}

/// The first packet that the part from `start` on shows.
pub(crate) fn shown_from(packets: &[Seen], start: usize) -> usize {
    let Some(near) = start.checked_sub(MARGIN) else {
        return 0;
    };
    // After a long answer without a place at rest, a part that shows less is easier to read.
    best(packets, (near.saturating_sub(REACH)..=near).rev())
        .or_else(|| (near..=start).find(|&at| rest(packets, at) > 0))
        .unwrap_or(near)
}

/// The end of what the part up to `end` shows.
pub(crate) fn shown_to(packets: &[Seen], end: usize) -> usize {
    let near = end + MARGIN;
    if near >= packets.len() {
        return packets.len();
    }
    best(packets, near..=(near + REACH).min(packets.len())).unwrap_or(near)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `q` and `a` send ten bytes, `.` an acknowledgment. A capital letter repeats the
    /// last ten bytes of its side. `>` and `<` swap the next two segments of a side.
    fn packets(text: &str) -> Vec<Seen> {
        let mut next = [u32::MAX - 25, 7];
        text.chars()
            .map(|c| {
                let answer = c.eq_ignore_ascii_case(&'a') || c == '<' || c == '(';
                let side = &mut next[usize::from(answer)];
                let from = match c {
                    '.' => {
                        return Seen {
                            carries: Carries::Nothing,
                            ..Seen::UNREAD
                        }
                    }
                    '?' => return Seen::UNREAD,
                    // Ahead of a segment that comes later, which `)` and `(` stand for.
                    '>' | '<' => side.wrapping_add(10),
                    ')' | '(' => side.wrapping_sub(20),
                    'Q' | 'A' => side.wrapping_sub(10),
                    _ => *side,
                };
                *side = match c {
                    '>' | '<' => side.wrapping_add(20),
                    'q' | 'a' => side.wrapping_add(10),
                    _ => *side,
                };
                Seen {
                    carries: Carries::Segment {
                        answer,
                        start: from,
                        end: from.wrapping_add(10),
                    },
                    ..Seen::UNREAD
                }
            })
            .collect()
    }

    fn rests(text: &str) -> String {
        let packets = packets(text);
        (0..=packets.len())
            .map(|at| char::from(b'0' + rest(&packets, at)))
            .collect()
    }

    #[test]
    fn a_place_is_at_rest_between_an_answer_and_the_next_request() {
        assert_eq!(rests("qa.qa."), "1122121");
        // Two segments of one answer, and an answer still owed.
        assert_eq!(rests("qaaqqaa"), "11121111");
    }

    #[test]
    fn nothing_is_at_rest_between_a_byte_and_its_later_copy_or_its_neighbor() {
        // The second request is sent again after its answer.
        assert_eq!(rests("qaqaQqa"), "11200111");
        // The answer's second half comes first.
        assert_eq!(rests("qa<(qa").chars().nth(3), Some('0'));
        // One packet that cannot be read hides both sides.
        assert_eq!(rests("qa?qa"), "100001");
    }

    #[test]
    fn nothing_is_at_rest_between_an_answer_and_a_request_captured_after_it() {
        let mut packets = packets("aqaqaq");
        for i in 0..packets.len() {
            // Each side has all that the other sent, and an answer has its request too.
            let Carries::Segment { answer, .. } = packets[i].carries else {
                unreachable!()
            };
            let mut sent = packets[..=(i + usize::from(answer))].iter().rev();
            packets[i].got = sent.find_map(|p| match p.carries {
                Carries::Segment { answer: a, end, .. } if a != answer => Some((a, end)),
                _ => None,
            });
        }
        let rests: Vec<_> = (0..=6).map(|at| rest(&packets, at)).collect();
        assert_eq!(rests, [1, 0, 1, 0, 1, 0, 1]);
    }

    #[test]
    fn edges_move_to_rest_and_stay_where_there_is_none() {
        let polls = packets(&"qa.".repeat(200));
        assert_eq!(cut(&polls, 0, 299), 299);
        assert_eq!(cut(&polls, 0, 298), 297);
        assert_eq!(shown_from(&polls, 300), 267);
        assert_eq!(shown_to(&polls, 300), 332);
        assert_eq!((shown_from(&polls, 20), shown_to(&polls, 580)), (0, 600));
        let unknown = vec![Seen::UNREAD; 600];
        assert_eq!(cut(&unknown, 0, 298), 298);
        assert_eq!(shown_from(&unknown, 300), 268);
        assert_eq!(shown_to(&unknown, 300), 332);
        // The packets of a long answer, each inside a message, and one place at rest after it.
        let mut answer = packets(&["qa", &"a".repeat(250), "qaqa"].concat());
        answer[2..252].iter_mut().for_each(|p| p.inside = true);
        assert_eq!(shown_from(&answer, 254), 252);
        assert_eq!(shown_from(&answer, 251), 219);
        assert_eq!(shown_from(&answer, 40), 1);
        // One part never gives up more than a quarter.
        assert_eq!(cut(&packets(&"a".repeat(100)), 40, 60), 60);
    }

    #[test]
    fn a_later_part_never_shows_less() {
        let mut text = "qa.".repeat(40);
        for (at, c) in [(50, "Q"), (77, "A"), (90, "?"), (101, "Q")] {
            text.replace_range(at..at + 1, c);
        }
        let packets = packets(&text);
        for at in 0..packets.len() {
            assert!(shown_from(&packets, at) <= shown_from(&packets, at + 1));
            assert!(shown_to(&packets, at) <= shown_to(&packets, at + 1));
            assert!(shown_from(&packets, at) + MARGIN <= at.max(MARGIN));
        }
    }
}
