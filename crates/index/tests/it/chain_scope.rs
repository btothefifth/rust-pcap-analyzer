//! Local interface ordinals belong to the evidence. Only the declared logical
//! interface belongs to a session, including after reopening the chain.
use crate::support::{config, udp, A, B};
use pcap_evidence_index::build::{RANGE_INDEX, SESSIONS};
use pcap_evidence_index::chain::declaration::{
    Declaration, Header, Line, LogicalInterface, Mapping, Member,
};
use pcap_evidence_index::chain::Chain;
use pcap_evidence_index::range::RangeIndex;
use pcap_evidence_index::{ErrorCode, IndexConfig, LedgerFull, ObjectIdentity};
use pcap_evidence_testkit::capture::PcapNg;
use pcap_evidence_testkit::json::{self, Value};
use pcap_evidence_testkit::packet::{Ethernet, Ipv4, ETHERTYPE_IPV4};
use pcap_evidence_testkit::scratch;
use std::fs;
use std::path::Path;

fn settings() -> IndexConfig {
    let mut cfg = config("v1");
    cfg.max_source_bytes = 16 << 10;
    cfg.max_work_bytes = 1 << 20;
    cfg.sort_memory_bytes = 128 << 10;
    cfg.max_sessions = 8;
    cfg.max_metadata_records = 16;
    cfg
}

const ETH0: &[u8] = b"\x02\0\x04\0eth0\0\0\0\0";
const ETH1: &[u8] = b"\x02\0\x04\0eth1\0\0\0\0";

fn rotations(dir: &Path) -> Declaration {
    let packet = udp((A, 1234), (B, 5678), b"same tuple");
    let first = PcapNg::new()
        .interface_with_options(1, 0, ETH0)
        .packet(0, 10, &packet);
    // Interface zero now observes another network. The original tap has
    // moved to interface one in a new section.
    let second = PcapNg::new()
        .section()
        .interface_with_options(1, 0, ETH1)
        .interface_with_options(1, 0, ETH0)
        .packet(0, 20, &packet)
        .packet(1, 21, &packet);
    fs::write(dir.join("first"), first.bytes()).unwrap();
    fs::write(dir.join("second"), second.bytes()).unwrap();

    let logical = |id, name: &str| LogicalInterface {
        id,
        link_type: 1,
        name: Some(name.into()),
    };
    let member = |sequence, key: &str, mappings| Member {
        sequence,
        object: ObjectIdentity {
            store: "local".into(),
            key: key.into(),
            version: "v1".into(),
        },
        expected_sha256: None,
        mappings,
    };
    let map = |section, interface, logical| Mapping {
        section,
        interface,
        logical,
    };
    Declaration {
        header: Header {
            capture_point: "tap".into(),
            epoch: [5; 32],
            interfaces: vec![logical(7, "eth0"), logical(9, "eth1")],
            lines: vec![],
        },
        members: vec![
            member(1, "first", vec![map(0, 0, 7)]),
            member(2, "second", vec![map(1, 0, 9), map(1, 1, 7)]),
        ],
    }
}

fn commit(chain: &Chain, dir: &Path, n: u32) {
    let key = &chain.declaration().members[n as usize - 1].object.key;
    let worker = chain.prepare(n, &dir.join(key)).unwrap();
    assert!(chain.resolve(1, n).is_err());
    assert!(worker.commit().unwrap());
}

fn sessions(chain: &Chain, n: u32) -> Vec<Value> {
    let dir = chain.resolve(1, n).unwrap().directory;
    json::lines(fs::read(dir.join(SESSIONS)).unwrap())
}

#[test]
fn remapped_interface_continues_and_reused_ordinal_stays_separate() {
    let dir = scratch!("chain-scope");
    let declaration = rotations(&dir);
    let mut prefix = declaration.clone();
    prefix.members.pop();
    let first = Chain::open(&dir, prefix, settings()).unwrap();
    commit(&first, &dir, 1);
    let original = sessions(&first, 1);
    assert_eq!(original.len(), 1);
    assert_eq!(original[0].u64_at("scope.interface"), 7);
    let identity = original[0].str_at("identity");

    let chain = Chain::open(&dir, declaration, settings()).unwrap();
    commit(&chain, &dir, 2);
    let rows = sessions(&chain, 2);
    assert_eq!(rows.len(), 2);
    let continued = &rows[0];
    assert_eq!(continued.str_at("identity"), identity);
    assert_eq!(continued.u64_at("birth_member"), 1);
    assert_eq!(continued.u64_at("scope.section"), 0);
    assert_eq!(continued.u64_at("scope.interface"), 7);
    assert_eq!(continued.dec_at("packets.initiator"), 2);
    assert_eq!(continued.dec_at("frames.count"), 1);
    let separate = &rows[1];
    assert_ne!(separate.str_at("identity"), identity);
    assert_eq!(separate.u64_at("birth_member"), 2);
    assert_eq!(separate.u64_at("scope.section"), 0);
    assert_eq!(separate.u64_at("scope.interface"), 9);
    assert_eq!(separate.dec_at("packets.initiator"), 1);

    let member = chain.resolve(1, 2).unwrap();
    let mut range = RangeIndex::open(&member.directory.join(RANGE_INDEX), 16).unwrap();
    for local in 0..2 {
        let packet = range.entry(local).unwrap();
        let interface = &range.metadata()[packet.block as usize];
        assert_eq!((interface.section, interface.interface), (1, local as u32));
    }
}

#[test]
fn name_and_link_mismatch_leave_the_previous_checkpoint_resumable() {
    let dir = scratch!("chain-scope-invalid");
    let chain = Chain::open(&dir, rotations(&dir), settings()).unwrap();
    commit(&chain, &dir, 1);
    let before = chain.snapshot().unwrap();
    for (link_type, name) in [(101, ETH0), (1, ETH1)] {
        let invalid = PcapNg::new()
            .section()
            .interface_with_options(1, 0, ETH1)
            .interface_with_options(link_type, 0, name);
        let source = dir.write("invalid", invalid.bytes());
        let error = chain.prepare(2, &source).err().unwrap();
        assert_eq!(error.code, ErrorCode::SourceMismatch);
        assert_eq!(error.field, "chain_interface");
        let after = chain.snapshot().unwrap();
        assert_eq!(after.head(), before.head());
        assert_eq!(after.sequence(), before.sequence());
        assert!(chain.resolve(1, 2).is_err());
    }
    commit(&chain, &dir, 2);
}

#[test]
fn earlier_entry_and_header_are_bound_but_a_new_epoch_starts_empty() {
    let dir = scratch!("chain-scope-epoch");
    let declaration = rotations(&dir);
    let chain = Chain::open(&dir, declaration.clone(), settings()).unwrap();
    commit(&chain, &dir, 1);
    commit(&chain, &dir, 2);
    let head = chain.resolve(1, 2).unwrap().entry;
    let first = sessions(&chain, 1);
    // Only the first mapping changed. The head member entry is identical.
    let mut changed = declaration.clone();
    changed.members[0].mappings[0].logical = 9;
    let error = Chain::open(&dir, changed, settings()).err().unwrap();
    assert_eq!(error.field, "checkpoint_declaration_mismatch");
    let mut changed = declaration.clone();
    changed.header.interfaces[0].name = Some("other".into());
    let error = Chain::open(&dir, changed, settings()).err().unwrap();
    assert_eq!(error.field, "checkpoint_declaration_mismatch");

    let mut restarted = declaration;
    restarted.header.epoch = [6; 32];
    let next = Chain::open(&dir, restarted, settings()).unwrap();
    assert_eq!(next.snapshot().unwrap().next_member(), 1);
    assert!(next.resolve(1, 1).is_err());
    commit(&next, &dir, 1);
    assert_ne!(
        sessions(&next, 1)[0].str_at("identity"),
        first[0].str_at("identity")
    );
    assert_eq!(chain.resolve(1, 2).unwrap().entry, head);
}

#[test]
fn resume_accepts_new_sort_memory_and_rejects_a_changed_profile() {
    let dir = scratch!("chain-scope-profile");
    let declaration = rotations(&dir);
    let chain = Chain::open(&dir, declaration.clone(), settings()).unwrap();
    commit(&chain, &dir, 1);
    let first = chain.resolve(1, 1).unwrap().entry;
    let mut larger = settings();
    larger.max_sessions *= 2;
    let mut cut = settings();
    cut.ledger_full = LedgerFull::Cut;
    for incompatible in [larger, cut] {
        let error = Chain::open(&dir, declaration.clone(), incompatible)
            .err()
            .unwrap();
        assert_eq!(error.field, "checkpoint_profile");
    }
    let mut tiny = settings();
    tiny.sort_memory_bytes = 1;
    let limited = Chain::open(&dir, declaration.clone(), tiny).unwrap();
    let source = dir.join(&declaration.members[1].object.key);
    assert_eq!(
        limited.prepare(2, &source).err().unwrap().field,
        "index_sort_memory"
    );
    assert_eq!(limited.snapshot().unwrap().head(), Some(first));
    let mut retry = settings();
    retry.sort_memory_bytes *= 2;
    let resumed = Chain::open(&dir, declaration, retry).unwrap();
    assert_eq!(resumed.resolve(1, 1).unwrap().entry, first);
    commit(&resumed, &dir, 2);
    assert_eq!(
        sessions(&resumed, 2)[0].str_at("identity"),
        sessions(&resumed, 1)[0].str_at("identity")
    );
}

#[test]
fn the_sides_of_a_line_go_on_as_one_connection_with_a_clock_each() {
    let dir = scratch!("chain-scope-line");
    let mut declaration = rotations(&dir);
    let member = |sequence: usize, logical| {
        let mut member = declaration.members[0].clone();
        member.sequence = sequence as u32;
        member.object.key = format!("part{sequence}");
        member.mappings[0].logical = logical;
        member
    };
    let (there, back) = (((A, 1234), (B, 5678)), ((B, 5678), (A, 1234)));
    // The second side is by a clock that is minutes behind. In the end the first one is set back.
    let parts = [
        (7, ETH0, 1_000, there),
        (9, ETH1, 900, back),
        (7, ETH0, 1_001, there),
        (9, ETH1, 901, back),
        (7, ETH0, 950, there),
    ];
    declaration.members = Vec::from_iter((1..).zip(parts).map(|(n, part)| member(n, part.0)));
    for (n, (_, name, seconds, (from, to))) in (1..).zip(parts) {
        let file = PcapNg::new().interface_with_options(1, 0, name).packet(
            0,
            seconds * 1_000_000,
            &udp(from, to, b"half"),
        );
        fs::write(dir.join(format!("part{n}")), file.bytes()).unwrap();
    }
    let births = |declaration: Declaration| {
        let mut seen = Vec::new();
        for n in 1..=parts.len() as u32 {
            // Each file finds the state of the one before it on the disk.
            let chain = Chain::open(&dir, declaration.clone(), settings()).unwrap();
            commit(&chain, &dir, n);
            let rows = sessions(&chain, n);
            // One that a file closes comes before those that begin there.
            let row = rows.last().unwrap();
            seen.push((row.u64_at("birth_member"), row.u64_at("scope.interface")));
            if n == 4 && !declaration.header.lines.is_empty() {
                assert_eq!(row.dec_at("packets.initiator"), 2);
                assert_eq!(row.dec_at("packets.responder"), 2);
            }
        }
        seen
    };
    let mut alone = declaration.clone();
    alone.header.epoch = [6; 32];
    declaration.header.lines = vec![Line {
        id: 12,
        sides: [7, 9],
        vlans: vec![],
        tolerance_ns: 300_000_000_000,
    }];
    assert_eq!(
        births(declaration),
        [(1, 12), (1, 12), (1, 12), (1, 12), (5, 12)]
    );
    let scopes: Vec<_> = births(alone).into_iter().map(|(_, scope)| scope).collect();
    assert_eq!(scopes, [7, 9, 7, 9, 7]);
}

/// The pieces of a divided packet are joined by the interface that the file gives them. A new
/// section of the file has another one, whatever the declaration says. Only on a line the
/// declaration comes first, because each side can have marks of its own.
#[test]
fn a_packet_divided_over_two_sections_is_whole_only_on_a_line() {
    let dir = scratch!("chain-scope-divided");
    let mut declaration = rotations(&dir);
    declaration.members.truncate(1);
    let (whole, ip) = (udp((A, 1234), (B, 5678), &[7; 40]), 14 + 20);
    let datagram = &whole[ip..];
    let piece = |offset, more, data: &[u8]| {
        let header = Ipv4::new(A, B, 17).fragment(offset, more);
        Ethernet::new(ETHERTYPE_IPV4).frame(&header.packet(data))
    };
    let capture = PcapNg::new()
        .interface_with_options(1, 0, ETH0)
        .packet(0, 10, &piece(0, true, &datagram[..24]))
        .section()
        .interface_with_options(1, 0, ETH0)
        .packet(0, 11, &piece(24, false, &datagram[24..]));
    fs::write(dir.join("first"), capture.bytes()).unwrap();
    let mapping = Mapping {
        section: 1,
        ..declaration.members[0].mappings[0].clone()
    };
    declaration.members[0].mappings.push(mapping);
    let mut lined = declaration.clone();
    lined.header.epoch = [6; 32];
    lined.header.lines = vec![Line {
        id: 12,
        sides: [7, 9],
        vlans: vec![],
        tolerance_ns: 1,
    }];
    for (declaration, expected) in [(declaration, 0), (lined, 1)] {
        let chain = Chain::open(&dir, declaration, settings()).unwrap();
        commit(&chain, &dir, 1);
        assert_eq!(sessions(&chain, 1).len(), expected);
    }
}
