use super::*;
use crate::events::EventKind;
use pcap_evidence_core::layers::{self as network, Decoded};
use pcap_evidence_core::provenance::EvidenceBytes;
use pcap_evidence_core::reassembly::{PrefixVerdict, TunnelledTcp};

#[derive(Default)]
struct Events(Vec<Event>);
impl EventSink for Events {
    fn run_id(&self) -> &str {
        "fragment-verdict-test"
    }
    fn emit(&mut self, e: &Event) -> Result<u64> {
        self.0.push(e.clone());
        Ok(self.0.len() as u64)
    }
}

#[test]
fn provisional_rejection_and_quarantine_keep_the_original_transaction_witness() {
    let input = include_bytes!("../../../../fixtures/semantics/modbus_fc23_split.pcap");
    let mut config = StreamConfig::default();
    config.base.checksum_policy = ChecksumPolicy::RequireValid;
    let registry = Registry::builtins(&config).unwrap();
    let namespace = sha256::digest(input);
    // Replay the same valid exchange on two interfaces. Apply the prefix
    // decisions directly so this test isolates the lifetime of the verdict.
    for (rejected, quarantined) in [(true, false), (false, true), (true, true)] {
        let mut reader =
            CaptureReader::new(&input[..], config.reader_limits(), config.base.parse_mode).unwrap();
        let mut events = Events::default();
        let mut walk = LayerWalk::new(walk_config(&config, namespace));
        let mut em = Emitter::new(&config, &registry, &mut events);
        let mut windows = Windows::new(&config);
        let mut observed = None;
        let mut original_session = None;
        while let Some(record) = reader.next_record().unwrap() {
            let Some((meta, bytes)) = record.packet() else {
                continue;
            };
            let packet = Packet {
                meta,
                data: bytes,
                record: &[],
                record_offset: record.offset(),
                warnings: &[],
            };
            walk.packet(&packet, &mut em, &mut windows).unwrap();
            let mut sibling = meta.clone();
            sibling.interface += 1;
            let packet = Packet {
                meta: &sibling,
                ..packet
            };
            walk.packet(&packet, &mut em, &mut windows).unwrap();
            if meta.frame == 4 {
                let id = PacketId {
                    capture: namespace,
                    frame: 8,
                    record_offset: input.len() as u64,
                };
                let scope = Scope {
                    section: meta.section,
                    interface: meta.interface,
                    link_interface: None,
                    vlans: Vec::new(),
                    tunnel: Default::default(),
                };
                let raw = EvidenceBytes::from_packet(bytes, id, 0);
                let Decoded::Ip(datagram) = network::decode(meta.link_type, &raw, scope).unwrap()
                else {
                    panic!("expected IP")
                };
                let classifier = TunnelledTcp {
                    policy: ChecksumPolicy::Observe,
                    max_depth: 0,
                };
                let (_, verdict) = classifier.walk(
                    &datagram,
                    network::HeaderUse::Pending(ChecksumPolicy::Observe),
                );
                let PrefixVerdict::Pending(header) = verdict else {
                    panic!("expected a TCP header")
                };
                let TcpWitness {
                    scope,
                    header: segment,
                    ..
                } = &header.witness;
                let (key, _) =
                    Key::canonical(scope.clone(), 6, segment.source, segment.destination);
                original_session = windows.active[&key].flow_ids.get(&0).copied();
                observed = Some(header);
            }
        }
        let header = observed.unwrap();
        let id = header.witness.packet;
        let packets = [id];
        windows
            .observe_tcp_header(
                &mut em,
                header.witness.clone(),
                id.frame,
                None,
                HeaderDisposition::AwaitingReassembly,
            )
            .unwrap();
        let verdict = if rejected {
            let refine = ReassemblyEvent::Refine {
                scope: header.witness.scope.clone(),
                header: header.witness.header,
                packets: packets.to_vec(),
                rejected: true,
            };
            let observe = ReassemblyEvent::Observe {
                witness: header.witness.clone(),
                disposition: HeaderDisposition::RejectedPrefix,
            };
            for event in [refine, observe] {
                windows.reassembly_event(&mut em, event, 9, None).unwrap();
            }
            PrefixVerdict::Rejected(header)
        } else {
            PrefixVerdict::Pending(header)
        };
        if quarantined {
            if let Some(retraction) = verdict.retraction(&packets) {
                windows
                    .reassembly_event(&mut em, retraction, 9, None)
                    .unwrap();
            }
        }
        finish(&mut walk, &mut em, &mut windows).unwrap();
        let session = original_session.unwrap();
        // The read mapping of each session, and whether a loss qualifies it.
        let mappings: Vec<_> = events
            .0
            .iter()
            .filter(|e| {
                e.kind() == EventKind::Transaction
                    && e.data_json().encode().contains("read_mapping")
            })
            .map(|e| {
                let qualified = e
                    .data_json()
                    .encode()
                    .contains("candidate_unverified_boundary");
                (e.session.unwrap(), qualified)
            })
            .collect();
        assert_eq!(mappings.len(), 2);
        assert!(mappings.contains(&(session, quarantined)));
        assert!(mappings
            .iter()
            .any(|(s, qualified)| *s != session && !qualified));
        let uncertain: Vec<_> = events
            .0
            .iter()
            .filter(|e| {
                e.data_json()
                    .encode()
                    .contains("tcp_generation_payload_uncertain")
            })
            .collect();
        assert_eq!(uncertain.len(), usize::from(quarantined));
        if let Some(e) = uncertain.first() {
            assert_eq!(e.session, Some(session));
            assert_eq!(e.evidence.packets, packets);
        }
    }
}
