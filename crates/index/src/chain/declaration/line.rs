//! Two interfaces that somebody declared to be the two directions of one line (ADR 0009).
//! Nothing here guesses: equal addresses, times or bytes join nothing.
use super::{bad, Header};
use crate::config::IndexEncoder;
use crate::Result;
use pcap_evidence_core::wire::Scope;
use std::collections::BTreeSet;

pub const MAX_TOLERANCE_NS: u64 = 3_600_000_000_000;
/// The deepest stack that the link layer reads.
pub(super) const MAX_VLANS: usize = 8;
pub(super) const MAX_PAIRS: usize = 256;
/// A capture of all devices of a computer, where each packet names its device.
const SLL2: u32 = 276;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Line {
    /// The scope of a connection on the line has this number in the place of an interface.
    pub id: u32,
    /// The interface of each direction.
    pub sides: [u32; 2],
    /// VLAN stacks, one of each side, that are the same network. A connection there has the
    /// stack of the first side. All others belong together only if they are equal.
    pub vlans: Vec<[Vec<u16>; 2]>,
    /// How far apart the two halves of the same moment can be, by their clocks and by the
    /// order of their files.
    pub tolerance_ns: u64,
}

impl Line {
    /// Which side an interface is.
    pub fn side(&self, interface: u32) -> Option<usize> {
        self.sides.iter().position(|side| *side == interface)
    }

    /// Give the packets of a side the scope of the line. A stack that stands for a network of
    /// the other side only is not known here, so it stays on its own interface.
    fn join(&self, side: usize, scope: &mut Scope) {
        let pair = |side: usize| self.vlans.iter().find(|pair| pair[side] == scope.vlans);
        match (pair(side), pair(1 - side)) {
            (Some([first, _]), _) => scope.vlans = first.clone(),
            (None, Some(_)) => return,
            (None, None) => {}
        }
        scope.interface = self.id;
    }

    pub(super) fn encode(&self, e: &mut IndexEncoder) {
        for number in [self.id, self.sides[0], self.sides[1]] {
            e.u32(number);
        }
        e.u32(self.vlans.len() as u32);
        for stack in self.vlans.iter().flatten() {
            e.u8(stack.len() as u8);
            stack.iter().for_each(|tag| e.u16(*tag));
        }
        e.u64(self.tolerance_ns);
    }
}

impl Header {
    /// The line of an interface, and which side of it that is.
    pub fn line(&self, interface: u32) -> Option<(&Line, usize)> {
        let found = |line: &'_ Line| line.side(interface);
        self.lines
            .iter()
            .find_map(|line| Some((line, found(line)?)))
    }

    /// The scope of a connection for a packet of a declared interface.
    pub fn join(&self, scope: &mut Scope) {
        if let Some((line, side)) = self.line(scope.interface) {
            line.join(side, scope);
        }
    }
}

pub(super) fn validate(header: &Header) -> Result<()> {
    if !header.lines.windows(2).all(|w| w[0].id < w[1].id) {
        return Err(bad("expected lines in ID order"));
    }
    let mut sides = BTreeSet::new();
    for line in &header.lines {
        if header.interfaces.iter().any(|i| i.id == line.id) {
            return Err(bad("a line has the number of an interface"));
        }
        if line.sides[0] == line.sides[1] {
            return Err(bad("a line needs two different interfaces"));
        }
        let mut links = Vec::new();
        for side in line.sides {
            links.push(header.interface(side)?.link_type);
            if !sides.insert(side) {
                return Err(bad("an interface is in two lines"));
            }
        }
        if links[0] != links[1] {
            return Err(bad("the two sides of a line have different link types"));
        }
        if links[0] == SLL2 {
            return Err(bad(
                "an interface with packets of several devices is no side of a line",
            ));
        }
        if !(1..=MAX_TOLERANCE_NS).contains(&line.tolerance_ns) {
            return Err(bad("a line needs a tolerance of at most an hour"));
        }
        if line.vlans.len() > MAX_PAIRS {
            return Err(bad("a line has too many pairs of VLAN stacks"));
        }
        let mut stacks = [BTreeSet::new(), BTreeSet::new()];
        for pair in &line.vlans {
            if pair[0] == pair[1] {
                return Err(bad("equal VLAN stacks belong together without a pair"));
            }
            for (seen, stack) in stacks.iter_mut().zip(pair) {
                if stack.len() > MAX_VLANS || stack.iter().any(|tag| *tag > 4095) {
                    return Err(bad("invalid VLAN stack"));
                }
                if !seen.insert(stack) {
                    return Err(bad("a VLAN stack of one side is in two pairs"));
                }
            }
        }
    }
    Ok(())
}
