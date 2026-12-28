//! Random recordings in many files. Whatever happens between two files and inside them, the
//! program goes on with its own checkpoint, and an audit from the start gives the same.
use crate::chain::declaration;
use crate::support::*;
use pcap_evidence_index::chain::declaration::Member;
use pcap_evidence_index::chain::Chain;
use pcap_evidence_index::{IndexConfig, LedgerFull, TcpPolicy};
use pcap_evidence_testkit::capture::PcapNg;
use pcap_evidence_testkit::scratch;
use pcap_evidence_testkit::talk::Random;
use std::fs;

const SEEDS: u64 = 150;
const THREADS: usize = 64;
/// In the unit of the times.
const SECOND: u64 = 1_000_000;
const SERVER: End = (B, 502);

/// Where both sides of the connection on one port have come to.
#[derive(Clone, Copy, Default)]
struct Talk {
    client: u32,
    server: u32,
}

/// What one port does next. Some of it is the usual talk, and the rest is what goes wrong.
fn act(port: u16, talk: &mut Talk, random: &mut Random) -> Vec<Vec<u8>> {
    let client = (A, port);
    let Talk {
        client: c,
        server: s,
    } = *talk;
    match random.below(12) {
        0 => {
            *talk = Talk {
                client: random.below(1 << 32) as u32,
                server: random.below(1 << 32) as u32,
            };
            let syn = tcp(client, SERVER, talk.client, 0, SYN, b"");
            let answer = tcp(
                SERVER,
                client,
                talk.server,
                talk.client.wrapping_add(1),
                SYN_ACK,
                b"",
            );
            talk.client = talk.client.wrapping_add(1);
            talk.server = talk.server.wrapping_add(1);
            vec![syn, answer]
        }
        // Nobody answers it, and the connection before can go on.
        1 => vec![tcp(
            client,
            SERVER,
            random.below(1 << 32) as u32,
            0,
            SYN,
            b"",
        )],
        2 => vec![tcp(
            SERVER,
            client,
            s,
            c,
            if random.chance(500) { RST } else { FIN_ACK },
            b"",
        )],
        3 => {
            talk.client = c.wrapping_add(random.below(5000) as u32);
            vec![]
        }
        4 => {
            talk.client = c.wrapping_add(3);
            vec![tcp(client, SERVER, c, s, PSH_ACK, b"ask")]
        }
        5 => vec![tcp(client, SERVER, c, s, ACK, b"")],
        _ => {
            (talk.client, talk.server) = (c.wrapping_add(3), s.wrapping_add(4));
            vec![
                tcp(client, SERVER, c, s, PSH_ACK, b"ask"),
                tcp(SERVER, client, s, talk.client, PSH_ACK, b"tell"),
            ]
        }
    }
}

/// One file from the time `now`, and the time where it ends. In a thousand of its packets this many
/// have no time, but never the first.
fn file(talks: &mut [Talk], mut now: u64, untimed: u64, random: &mut Random) -> (Vec<u8>, u64) {
    let mut capture = PcapNg::new().interface(1, 0);
    let mut first = true;
    for _ in 0..1 + random.below(8) {
        if random.chance(150) {
            // Others show that much time went by.
            for n in 0..70 {
                now += 3;
                first = false;
                capture = capture.packet(0, now * SECOND, &udp((A, n), (B, 9), b"x"));
            }
        }
        now += [0, 1, 7, 200][random.below(4) as usize];
        let port = random.below(talks.len() as u64) as usize;
        for frame in act(40_000 + port as u16, &mut talks[port], random) {
            capture = if !first && random.chance(untimed) {
                capture.simple_packet(frame.len() as u32, &frame)
            } else {
                capture.packet(0, now * SECOND, &frame)
            };
            first = false;
        }
        if random.chance(200) {
            capture = capture.packet(0, now * SECOND + 1, &udp((A, 7), (B, 9), b"x"));
            first = false;
        }
    }
    let last = udp((A, 8), (B, 9), b"x");
    (capture.packet(0, now * SECOND + 2, &last).bytes(), now)
}

fn config(random: &mut Random) -> IndexConfig {
    let mut config = crate::support::config("v");
    config.max_source_bytes = 64 << 10;
    config.max_work_bytes = 8 << 20;
    config.sort_memory_bytes = 192 << 10;
    config.max_metadata_records = 16;
    if random.chance(300) {
        config.max_sessions = 3 + random.below(4) as usize;
        config.ledger_full = LedgerFull::Cut;
    } else if random.chance(100) {
        config.tcp_policy = TcpPolicy::Tracker;
    }
    if random.chance(200) {
        config.idle_frames = 10;
    }
    config
}

/// What goes wrong with one recording, if anything does.
fn follow(seed: u64) -> Result<(), String> {
    let random = &mut Random(seed * 0x9e37_79b9);
    let root = scratch!("random-chain");
    let count = 3 + random.below(5) as u32;
    let config = config(random);
    let mut talks = vec![Talk::default(); 1 + random.below(4) as usize];
    let untimed = [0, 0, 0, 300][random.below(4) as usize];
    let mut now = 1_000_000;
    // Each time the program begins anew.
    let open = || Chain::open(&root, declaration(count), config.clone()).unwrap();
    let ran = (1..=count).try_for_each(|n| {
        if n > 1 && random.chance(150) {
            return open().prepare_gap(n, 1, 1)?.commit().map(drop);
        }
        now = match random.below(6) {
            0 => now - 60,
            1 => now - 9000,
            2 => now + 9000,
            _ => now + 1,
        };
        let (bytes, end) = file(&mut talks, now, untimed, random);
        now = end;
        let path = root.join(format!("{n}.pcap"));
        fs::write(&path, bytes).unwrap();
        open().prepare(n, &path)?.commit().map(drop)
    });
    let source = |m: &Member| Ok(root.join(format!("{}.pcap", m.sequence)));
    let audited = ran.and_then(|()| open().verify(source));
    let audited = audited.map_err(|e| format!("recording {seed}: {e:?}"))?;
    assert_eq!(audited, count);
    Ok(())
}

#[test]
fn a_random_recording_goes_on_after_every_file_and_an_audit_agrees() {
    let seeds: Vec<u64> = (1..=SEEDS).collect();
    let wrong: Vec<String> = std::thread::scope(|scope| {
        let some = seeds.chunks(seeds.len().div_ceil(THREADS));
        let threads: Vec<_> = some
            .map(|some| {
                scope.spawn(|| {
                    some.iter()
                        .filter_map(|&n| follow(n).err())
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let found = threads
            .into_iter()
            .flat_map(|thread| thread.join().unwrap());
        found.collect()
    });
    assert!(wrong.is_empty(), "{} of {SEEDS}: {wrong:#?}", wrong.len());
}
