//! Versioned Modbus register maps. Scope selection is independent of time:
//! a gap in the chosen device's history cannot activate a broader map.
mod load;
mod scope;
#[cfg(test)]
mod tests;

use crate::Digest;
use pcap_evidence_core::{
    json::Json,
    wire::{Endpoint, Scope},
    Error, ErrorCode, Result,
};
use pcap_evidence_protocols::modbus::registers::DeviceMap;
use scope::Declared;
use std::collections::BTreeMap;

pub use scope::scope_json;

pub const MAX_MODEL_BYTES: usize = 1 << 20;

fn invalid(field: &'static str) -> Error {
    Error::new(
        ErrorCode::Usage,
        0,
        field,
        "invalid register map declaration",
    )
}

type Histories = BTreeMap<Declared, Vec<Version>>;

#[derive(Clone, Debug)]
pub struct Maps {
    devices: BTreeMap<(Endpoint, u8), Histories>,
    digest: Digest,
}

#[derive(Clone, Debug)]
pub struct Version {
    pub identifier: String,
    pub version: String,
    pub sha256: Digest,
    pub holding: DeviceMap,
    pub input: DeviceMap,
    declaration: String,
    interval: Option<(i128, i128)>,
}

impl Version {
    /// The matched declaration includes each explicitly open component.
    pub fn scope(&self) -> String {
        self.declaration.clone()
    }

    pub fn validity(&self) -> Json {
        self.interval.map_or("all_time".into(), |(start, end)| {
            Json::object([
                ("start_unix_ns", Json::int(start)),
                ("end_unix_ns", Json::int(end)),
            ])
        })
    }

    fn covers(&self, instant: Option<i128>) -> bool {
        self.interval
            .is_none_or(|(start, end)| instant.is_some_and(|t| start <= t && t < end))
    }
}

#[derive(Debug, Default)]
pub struct Selection<'a> {
    /// None only if the chosen version can be used.
    pub reason: Option<&'static str>,
    pub scope: Option<String>,
    pub request: Option<&'a Version>,
    pub response: Option<&'a Version>,
}

impl Maps {
    /// SHA-256 of the entire supplied document, including whitespace.
    pub fn sha256(&self) -> Digest {
        self.digest
    }

    /// Supply None for writes, Some(None) for an untimed response, or
    /// Some(Some(t)) for a response with an exact Unix nanosecond timestamp.
    pub fn select(
        &self,
        server: Endpoint,
        unit_id: u8,
        capture_point: &str,
        scope: &Scope,
        request_ns: Option<i128>,
        response_ns: Option<Option<i128>>,
    ) -> Selection<'_> {
        let mut result = Selection::default();
        let candidates = self
            .devices
            .get(&(server, unit_id))
            .into_iter()
            .flatten()
            .filter(|(d, _)| d.matches(capture_point, scope));
        // Among matches the fixed values necessarily agree. A unique most
        // specific declaration fixes the union of all their fixed components.
        let union = candidates.clone().fold(0, |mask, (d, _)| mask | d.mask());
        let mut candidates = candidates.peekable();
        if candidates.peek().is_none() {
            result.reason = Some("no_map_version");
            return result;
        }
        let Some((declaration, history)) = candidates.find(|(d, _)| d.mask() == union) else {
            result.reason = Some("map_scope_ambiguous");
            return result;
        };
        result.scope = Some(declaration.json().encode());
        let lookup = |t| history.iter().find(|version| version.covers(t));
        result.request = lookup(request_ns);
        let Some(request) = result.request else {
            result.reason = Some(if request_ns.is_none() {
                "map_time_unknown"
            } else {
                "no_map_version"
            });
            return result;
        };
        if let Some(response) = response_ns {
            result.response = lookup(response);
            if !request.covers(response) {
                result.reason = Some(if response.is_none() {
                    "map_time_unknown"
                } else if result.response.is_some() {
                    "map_version_changed_within_transaction"
                } else {
                    "map_time_mismatch"
                });
            }
        }
        result
    }
}
