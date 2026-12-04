//! `bgp state STORE --evidence full --output NEW_FILE`: the full-evidence
//! state of a loaded store. Without `--evidence full`, `state` is a replay
//! verb (see `replay`).
use super::stored::Loaded;
use pcap_evidence_core::Result;

pub(super) fn encode(loaded: &Loaded) -> Result<String> {
    loaded.store.state_evidence(&loaded.limits)
}
