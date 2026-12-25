//! Content-first selection for the snapshot engine. Every registered application
//! is probed on every chunk of a flow; configured ports remain an explicitly
//! reported fallback. The engine stores each flow's [`Selection`] in its
//! `Analysis`, and the report reads it from there.
use crate::{
    engine::{Analysis, Config},
    protocol::{Application, ProbeInput, ProbeRegistry, ProbeResult, ProbeTransport, ProtocolId},
};
use pcap_evidence_core::{json::Json, tcp::FlowResult, Result};

#[derive(Clone, Debug)]
pub struct Selection {
    pub basis: &'static str,
    /// Selected protocols in registration order.
    pub matched: Vec<&'static str>,
    /// Their indices in the registry that selected them.
    entries: Vec<usize>,
}
impl Selection {
    /// More than one interpretation remains; the engine decodes none of them.
    pub fn ambiguous(&self) -> bool {
        self.matched.len() > 1
    }
    /// The registry index of the one selected application.
    pub(crate) fn single(&self) -> Option<usize> {
        match self.entries[..] {
            [index] => Some(index),
            _ => None,
        }
    }
}

/// [`classify`] with the built-in applications.
pub fn classify_flow(flow: &FlowResult, config: &Config) -> Result<Selection> {
    classify(&ProbeRegistry::applications()?, flow, config, None)
}

/// Content matches over every chunk of both directions, joined with the protocols
/// whose configured ports either endpoint uses. `named` is what the caller knows about
/// the start of the connection. It counts like a configured port.
pub fn classify(
    registry: &ProbeRegistry<dyn Application>,
    flow: &FlowResult,
    config: &Config,
    named: Option<ProtocolId>,
) -> Result<Selection> {
    let entries = registry.entries();
    let mut content = vec![false; entries.len()];
    for (direction, stream) in flow.streams.iter().enumerate() {
        let Some(stream) = stream else {
            continue;
        };
        for chunk in &stream.chunks {
            if chunk.bytes.is_empty() {
                continue;
            }
            let (source_port, destination_port) = if direction == 0 {
                (flow.key.a.port, flow.key.b.port)
            } else {
                (flow.key.b.port, flow.key.a.port)
            };
            let prefix = &chunk.bytes.data()[..chunk.bytes.len().min(4096)];
            let observations = registry.inspect(&ProbeInput {
                transport: ProbeTransport::Tcp,
                source_port,
                destination_port,
                prefix,
            })?;
            for (matched, observation) in content.iter_mut().zip(observations) {
                *matched |= matches!(observation.result, ProbeResult::Match { .. });
            }
        }
    }
    let hinted: Vec<bool> = entries
        .iter()
        .map(|entry| {
            let ports = config.ports(entry.id());
            named == Some(entry.id())
                || ports.contains(&flow.key.a.port)
                || ports.contains(&flow.key.b.port)
        })
        .collect();
    // A configured port is a hint, not a forced answer. If it conflicts with a
    // content match, retain both interpretations so the caller can report an
    // explicit ambiguity instead of silently trusting either source. Where both
    // agree, they decide: a client can happen to use another protocol's port, and
    // bytes of one protocol can look like a frame of another.
    let any_content = content.contains(&true);
    let confirmed = (0..entries.len()).any(|i| content[i] && hinted[i]);
    let selected: Vec<usize> = (0..entries.len())
        .filter(|&index| match confirmed {
            true => content[index] && hinted[index],
            false => content[index] || hinted[index],
        })
        .collect();
    let conflicting_hint = any_content && selected.iter().any(|&index| !content[index]);
    let basis = if any_content {
        if conflicting_hint {
            "content_and_configured_port_hint"
        } else {
            "content"
        }
    } else if !selected.is_empty() {
        "configured_port_hint_unconfirmed_by_probe"
    } else {
        "none"
    };
    Ok(Selection {
        basis,
        matched: selected
            .iter()
            .map(|&index| entries[index].protocol())
            .collect(),
        entries: selected,
    })
}
pub fn analysis_json(analysis: &Analysis) -> Result<Json> {
    Ok(Json::Array(flow_records(analysis).collect::<Result<_>>()?))
}

pub(crate) fn flow_records(analysis: &Analysis) -> impl Iterator<Item = Result<Json>> + '_ {
    analysis
        .flows()
        .iter()
        .zip(analysis.selections())
        .map(|(flow, s)| {
            Ok(Json::object([
                ("flow", Json::int(flow.id)),
                ("basis", s.basis.into()),
                (
                    "matches",
                    Json::array(s.matched.iter().map(|name| Json::from(*name))),
                ),
                ("ambiguous", s.ambiguous().into()),
            ]))
        })
}
