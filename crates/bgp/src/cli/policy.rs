//! `bgp policy STORE --policy-profile PROFILE --output NEW_FILE [FILTERS]`:
//! apply a policy profile to the selected routes of a loaded store.
use super::stored::{Loaded, StoreArgs};
use crate::persisted::PolicyProfile;
use pcap_evidence_core::Result;

pub(super) fn encode(loaded: &Loaded, args: &StoreArgs) -> Result<String> {
    let path = args.policy_profile.as_ref().ok_or_else(args.usage)?;
    let profile = PolicyProfile::read(path, &loaded.limits)?;
    if args.full_evidence {
        loaded
            .store
            .policy_evidence(&args.filters, &profile, &loaded.limits)
    } else {
        loaded.store.policy(&args.filters, &profile, &loaded.limits)
    }
}
