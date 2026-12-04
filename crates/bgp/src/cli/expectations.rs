//! `bgp expectations STORE --profile PROFILE --output NEW_FILE`: check a
//! loaded store against an expectation profile.
use super::stored::{Loaded, StoreArgs};
use crate::persisted::analysis::ExpectationProfile;
use pcap_evidence_core::Result;

pub(super) fn encode(loaded: &Loaded, args: &StoreArgs) -> Result<String> {
    let path = args.expectation_profile.as_ref().ok_or_else(args.usage)?;
    let profile = ExpectationProfile::read(path, &loaded.limits)?;
    loaded.store.expectations(&profile, &loaded.limits)
}
