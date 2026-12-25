//! What both engines report of a capture. A message is known by the place of its first byte.
use super::{At, Captured, Reported};
use crate::parity::stream_config;
use pcap_evidence::correlate::MessageRef;
use pcap_evidence::engine::{self, ApplicationData, Config, Tunnels};
use pcap_evidence_core::provenance::SourceSpan;
use pcap_evidence_stream::{
    analyze_reader, events::Payload, Event, EventSink, Registry, StreamConfig,
};

/// Where the data begins, after Ethernet, IPv4 and TCP.
const HEADERS: usize = 14 + 20 + 20;

fn place(captured: &Captured, first: &SourceSpan) -> At {
    let (side, start) = captured.packets[first.packet.frame as usize - 1];
    (side, start + (first.packet_start - HEADERS) as u32)
}

fn config() -> Config {
    Config {
        tunnels: Some(Tunnels::default()),
        ..Config::default()
    }
}

fn sorted(mut found: Vec<Reported>) -> Vec<Reported> {
    for one in &mut found {
        one.requests.sort_unstable();
        one.responses.sort_unstable();
        one.others.sort_unstable();
    }
    found.sort_unstable();
    found
}

pub(super) fn snapshot(captured: &Captured, protocol: &str) -> Vec<Reported> {
    let analysis = engine::analyze(&captured.bytes, config()).unwrap();
    assert!(analysis.correlation_error.is_none());
    let at = |r: &MessageRef| {
        let raw = match &analysis.applications()[r.application].data {
            ApplicationData::Dnp3(d) => {
                let fragment = d.messages()[r.message].fragments()[0];
                d.frames()[d.fragments()[fragment].frames()[0]].raw()
            }
            ApplicationData::Iec104(d) => d.messages[r.message].raw(),
            _ => panic!("another protocol"),
        };
        place(captured, &raw.spans()[0])
    };
    let list = |refs: &[MessageRef]| refs.iter().map(at).collect();
    let found = analysis.transactions.iter().map(|t| {
        assert_eq!(t.protocol, protocol);
        Reported {
            reason: t.verdict.reason().to_owned(),
            requests: list(&t.requests),
            responses: list(&t.responses),
            others: list(&t.unclassified),
        }
    });
    sorted(found.collect())
}

#[derive(Default)]
struct Events(Vec<Event>);
impl EventSink for Events {
    fn run_id(&self) -> &str {
        "truth"
    }
    fn emit(&mut self, event: &Event) -> pcap_evidence_stream::Result<u64> {
        self.0.push(event.clone());
        Ok(self.0.len() as u64)
    }
}

/// How the stream engine reads a capture.
#[derive(Clone, Copy)]
pub(super) struct Reading {
    /// It may go by the port of a device.
    ports: bool,
    /// It looks at so many packets of a connection at once, or at all of them.
    window: Option<usize>,
}
impl Reading {
    pub(super) const WHOLE: Self = Self {
        ports: true,
        window: None,
    };
    pub(super) const WITHOUT_PORTS: Self = Self {
        ports: false,
        ..Self::WHOLE
    };
    pub(super) const fn in_windows(packets: usize) -> Self {
        Self {
            window: Some(packets),
            ..Self::WHOLE
        }
    }
}

/// What the stream engine says of a capture if it reads each connection as a whole, but for
/// what `change` does.
pub(super) fn events(capture: &[u8], change: impl FnOnce(&mut StreamConfig)) -> Vec<Event> {
    let mut config = StreamConfig {
        max_event_bytes: 64 << 20,
        ..stream_config(&config())
    };
    change(&mut config);
    let registry = Registry::builtins(&config).unwrap();
    let mut events = Events::default();
    analyze_reader(capture, config, &registry, &mut events).unwrap();
    events.0
}

pub(super) fn stream(captured: &Captured, protocol: &str, reading: Reading) -> Vec<Reported> {
    let events = events(&captured.bytes, |config| {
        config.allow_port_hints = reading.ports;
        config.window_packets = reading.window.unwrap_or(config.window_packets);
    });
    // The event of a DNP3 message has its bytes without the headers of link and transport.
    let before = if protocol == "dnp3" { 10 + 1 } else { 0 };
    let at = |number: &u64| {
        let event = &events[*number as usize - 1];
        let (side, start) = place(captured, &event.evidence.spans[0]);
        (side, start - before)
    };
    let list = |numbers: &[u64]| numbers.iter().map(at).collect();
    let found = events.iter().filter_map(|event| {
        let Payload::Transaction(t) = &event.data else {
            return None;
        };
        if event.protocol.as_deref() != Some(protocol) {
            // The rest of a message can look like the start of one of another protocol.
            assert_ne!(captured.before, [0, 0]);
            return None;
        }
        Some(Reported {
            reason: t.reason.to_owned(),
            requests: list(&t.requests),
            responses: list(&t.responses),
            others: list(&t.unclassified),
        })
    });
    sorted(found.collect())
}
