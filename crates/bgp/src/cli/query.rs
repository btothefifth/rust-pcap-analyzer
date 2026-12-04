//! `bgp query STORE --output NEW_FILE [FILTERS] [--evidence legacy|full]`:
//! selected route rows of a loaded store. `query --session ID` alone is a
//! replay verb (see `replay`).
use super::stored::{Loaded, StoreArgs};
use pcap_evidence_core::Result;

pub(super) fn encode(loaded: &Loaded, args: &StoreArgs) -> Result<String> {
    if args.full_evidence {
        loaded.store.query_evidence(&args.filters, &loaded.limits)
    } else {
        loaded.store.query(&args.filters, &loaded.limits)
    }
}
