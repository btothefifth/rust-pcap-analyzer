//! Checks the `bgp_mrt` and `bgp_bmp` fuzz targets run against crate-private
//! replay (feature `fuzzing`; not part of the library API).
use crate::rib::legacy::candidate_state::imported::differential::{
    bmp_replay, constructions, mrt_replay,
};
use pcap_evidence_core::depth::Limits;

/// Every UPDATE that `data`, read as an MRT archive, replays to under the
/// default limits has the same observation (or the same error) built from its
/// typed record as from its rendered envelope. Panics where they differ.
pub fn imported_mrt_updates_agree(data: &[u8]) {
    mrt_replay(data, &Limits::default(), &mut |update| {
        let (typed, journal) = constructions(update);
        assert_eq!(
            typed, journal,
            "typed and journalled MRT observations differ"
        );
    });
}

/// [`imported_mrt_updates_agree`] for `data` read as a BMP stream.
pub fn imported_bmp_updates_agree(data: &[u8]) {
    bmp_replay(data, &Limits::default(), &mut |update| {
        let (typed, journal) = constructions(update);
        assert_eq!(
            typed, journal,
            "typed and journalled BMP observations differ"
        );
    });
}
