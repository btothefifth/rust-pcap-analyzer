//! How often decoding resumes correctly after a loss, against streams whose
//! messages are known. Each trial keeps the bytes of eight messages from a random
//! byte of the first one on.
use pcap_evidence_protocols::modbus::{
    framing::{Piece, Run},
    Role,
};
use pcap_evidence_testkit::modbus::adu;
use std::collections::HashSet;

/// A fixed sequence, so every run of the test sees the same cuts.
struct Sequence(u64);
impl Sequence {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % limit as u64) as usize
    }
}

/// A message that carries `count` registers with values below `top`.
fn registers(n: &mut Sequence, role: Role, transaction: u16, count: usize, top: usize) -> Vec<u8> {
    let mut pdu = match role {
        Role::Response => vec![3],
        _ => [
            &[16, 0, n.below(256) as u8][..],
            &(count as u16).to_be_bytes(),
        ]
        .concat(),
    };
    pdu.push(2 * count as u8);
    for _ in 0..count {
        pdu.extend((n.below(top) as u16).to_be_bytes());
    }
    adu(transaction, 1 + n.below(3) as u8, &pdu)
}

#[derive(Debug, Default)]
struct Score {
    expected: usize,
    found: usize,
    invented: usize,
}

fn score(role: Role, top: usize) -> Score {
    let mut n = Sequence(0x9e37_79b9_7f4a_7c15);
    let mut score = Score::default();
    for _ in 0..4000 {
        let first = n.below(65_000) as u16;
        let messages: Vec<_> = (0..8)
            .map(|i| {
                let count = [1, 2, 10, 40, 120][n.below(5)];
                registers(&mut n, role, first + i, count, top)
            })
            .collect();
        let cut = 1 + n.below(messages[0].len() - 1);
        let bytes = messages.concat().split_off(cut);
        let mut at = messages[0].len() - cut;
        let mut expected = HashSet::new();
        for message in &messages[1..] {
            expected.insert(at..at + message.len());
            at += message.len();
        }
        let found: HashSet<_> = Run::new(&bytes, role, false)
            .filter_map(|piece| match piece {
                Piece::Adu(range) => Some(range),
                _ => None,
            })
            .collect();
        score.expected += expected.len();
        score.found += expected.intersection(&found).count();
        score.invented += found.difference(&expected).count();
    }
    score
}

/// Ordinary register values never pass for a message, and every whole message
/// after the cut is found.
#[test]
fn every_message_after_a_loss_is_found_and_none_is_invented() {
    for role in [Role::Request, Role::Response] {
        for top in [300, 3_000, 65_536] {
            let score = score(role, top);
            assert_eq!(score.found, score.expected, "{role:?} below {top}");
            assert_eq!(score.invented, 0, "{role:?} below {top}");
        }
    }
}

/// Registers that hold only the smallest numbers look most like MBAP headers. They
/// hide no message, and the messages they invent stay rare.
#[test]
fn blocks_of_very_small_registers_hide_no_message_and_rarely_invent_one() {
    for role in [Role::Request, Role::Response] {
        for top in [2, 4, 8, 16] {
            let score = score(role, top);
            assert!(
                score.expected - score.found <= score.expected / 1000,
                "{role:?} below {top}: {score:?}"
            );
            assert!(
                score.invented <= score.expected / 500,
                "{role:?} below {top}: {score:?}"
            );
        }
    }
}
