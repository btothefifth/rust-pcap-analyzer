//! `bgp changes STORE --output NEW_FILE [FILTERS]`: route changes between
//! retained versions in a loaded store.
use super::stored::{Loaded, StoreArgs};
use pcap_evidence_core::Result;

pub(super) fn encode(loaded: &Loaded, args: &StoreArgs) -> Result<String> {
    loaded.store.changes(&args.filters, &loaded.limits)
}
