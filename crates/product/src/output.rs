//! Product sink owns only supplementary observations, not core reinterpretation.
use crate::{layer, Error, ErrorCode, Result};
use pcap_evidence_core::{
    json::Json,
    provenance::{Evidence, EvidenceBytes},
};
use pcap_evidence_stream::{
    events::{Diagnostic, DiagnosticDetail, Network, Payload},
    CapturedPacket, Event, EventKind, EventSink, EvidenceStatus, NdjsonSink,
};
use std::io::Write;

/// The encoding of an event stream, `--format ndjson|tlv`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventFormat {
    Ndjson,
    Tlv,
}

impl EventFormat {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "ndjson" => Some(Self::Ndjson),
            "tlv" => Some(Self::Tlv),
            _ => None,
        }
    }

    /// The events file in a workspace.
    pub fn file_name(self) -> &'static str {
        match self {
            Self::Ndjson => "events.ndjson",
            Self::Tlv => "events.tlv",
        }
    }

    /// Encode the events `body` emits to `writer` and finish the stream.
    pub fn write<W: Write>(
        self,
        writer: W,
        run: String,
        max_event_bytes: usize,
        body: impl FnOnce(&mut dyn EventSink) -> Result<()>,
    ) -> Result<W> {
        match self {
            Self::Ndjson => {
                let mut sink = NdjsonSink::new(writer, run, max_event_bytes)?;
                body(&mut sink)?;
                sink.finish()
            }
            #[cfg(feature = "binary")]
            Self::Tlv => {
                let mut sink = crate::tlv::TlvSink::new(writer, run, max_event_bytes)?;
                body(&mut sink)?;
                sink.finish()
            }
            #[cfg(not(feature = "binary"))]
            Self::Tlv => Err(Error::new(
                ErrorCode::Usage,
                0,
                "feature",
                "binary feature disabled",
            )),
        }
    }
}
/// Adds the product's supplementary observations to the stream's events. The
/// link decoders run on the bytes each packet event carries (`emit_packet`);
/// this sink never reads the source.
pub struct ProductSink<'a> {
    pub inner: &'a mut dyn EventSink,
    pub packets: u64,
    pub maximum: u64,
    pub profile: String,
    pub emitted: u64,
}
/// Adds a product field to an event's data.
fn extend(e: &mut Event, name: &'static str, value: Json) -> Result<()> {
    e.extend(name, value).map_err(|refusal| {
        Error::new(
            ErrorCode::Invariant,
            0,
            "product_extension",
            format!("product field {name} refused: {refusal:?}"),
        )
    })
}
impl ProductSink<'_> {
    fn send(&mut self, e: &Event) -> Result<u64> {
        let id = self.inner.emit(e)?;
        self.count()?;
        Ok(id)
    }
    fn count(&mut self) -> Result<()> {
        self.emitted = self
            .emitted
            .checked_add(1)
            .ok_or_else(|| Error::limit("product_event_count"))?;
        Ok(())
    }
    /// The event as this sink passes it on, once the packet budget admits it.
    fn admit(&mut self, e: &Event) -> Result<Event> {
        if e.kind() == EventKind::Packet {
            if self.packets >= self.maximum {
                return Err(Error::limit("product_packet_count"));
            }
            self.packets = self
                .packets
                .checked_add(1)
                .ok_or_else(|| Error::limit("product_packet_count"))?;
        }
        let mut own = e.clone();
        if own.kind() == EventKind::CaptureStart {
            extend(&mut own, "product_profile", self.profile.clone().into())?;
            extend(
                &mut own,
                "product_implementation",
                "pcap-evidence-product/0.2.0".into(),
            )?;
        }
        if own.kind() == EventKind::CaptureComplete {
            // The run's events include the supplementary ones. A plugin-built
            // (open) completion keeps its own count.
            if let Payload::CaptureComplete(complete) = &mut own.data {
                complete.events = self
                    .emitted
                    .checked_add(1)
                    .ok_or_else(|| Error::limit("product_event_count"))?;
            }
            extend(&mut own, "product_supplementary_events", true.into())?;
        }
        Ok(own)
    }
    /// Runs the product link decoders over the packet whose event is `id`.
    fn link(&mut self, id: u64, packet: &CapturedPacket<'_>) -> Result<()> {
        let bytes = packet.data();
        if bytes.len() > 1024 * 1024 {
            return Err(Error::limit("supplemental_packet_bytes"));
        }
        match layer::decode(packet.link_type(), bytes) {
            Ok(Some((at, d))) => {
                let raw = EvidenceBytes::from_packet(&bytes[at..at + d.consumed], packet.id(), at);
                let mut ev = Event::new(EvidenceStatus::Candidate, Network::Link(d.json()));
                ev.protocol = Some(d.protocol.name().into());
                ev.related_events.push(id);
                ev.evidence = Evidence::bytes(&raw);
                self.send(&ev)?;
            }
            Ok(None) => {}
            Err(err) => {
                let mut ev = Event::new(
                    if err.code == ErrorCode::UnsupportedTransport {
                        EvidenceStatus::Unsupported
                    } else {
                        EvidenceStatus::Rejected
                    },
                    Diagnostic::error(
                        pcap_evidence_core::pipeline::DiagnosticKind::LinkDecode.as_str(),
                        err,
                        DiagnosticDetail::Layer("product_link_subset"),
                    ),
                );
                ev.evidence = Evidence::packets(vec![packet.id()]);
                ev.related_events.push(id);
                self.send(&ev)?;
            }
        }
        Ok(())
    }
}
impl EventSink for ProductSink<'_> {
    fn run_id(&self) -> &str {
        self.inner.run_id()
    }
    fn emit(&mut self, e: &Event) -> Result<u64> {
        if e.kind() == EventKind::Packet {
            // Without its bytes the link decoders would silently skip the packet.
            return Err(Error::new(
                ErrorCode::Invariant,
                0,
                "product_packet",
                "packet event without its captured bytes",
            ));
        }
        let own = self.admit(e)?;
        self.send(&own)
    }
    fn emit_packet(&mut self, e: &Event, packet: &CapturedPacket<'_>) -> Result<u64> {
        packet.check(e)?;
        let own = self.admit(e)?;
        let id = self.inner.emit_packet(&own, packet)?;
        self.count()?;
        self.link(id, packet)?;
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Keep(Vec<Event>);
    impl EventSink for Keep {
        fn run_id(&self) -> &str {
            "keep"
        }
        fn emit(&mut self, e: &Event) -> Result<u64> {
            self.0.push(e.clone());
            Ok(self.0.len() as u64)
        }
    }

    /// Every completion object carries the supplementary-events flag; only
    /// the typed completion's count is the product's.
    #[test]
    fn an_open_completion_keeps_its_count_and_gets_the_flag() {
        let mut keep = Keep::default();
        let mut sink = ProductSink {
            inner: &mut keep,
            packets: 0,
            maximum: 10,
            profile: "it-light".into(),
            emitted: 0,
        };
        let open = Event::open(
            EventKind::CaptureComplete,
            EvidenceStatus::Observed,
            Json::object([("events", "7".into())]),
        );
        sink.emit(&open).unwrap();
        let out = &keep.0[0];
        assert_eq!(
            out.data_json().encode(),
            r#"{"events":"7","product_supplementary_events":true}"#
        );
    }
}
