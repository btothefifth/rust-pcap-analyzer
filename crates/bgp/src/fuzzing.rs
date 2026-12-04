//! Checks the `bgp_mrt` and `bgp_bmp` fuzz targets run against crate-private
//! replay (feature `fuzzing`; not part of the library API).
use crate::rib::legacy::candidate_state::imported::differential::{
    bmp_replay, constructions, mrt_replay,
};
use pcap_evidence_core::depth::Limits;

/// Every UPDATE, TABLE_DUMP_V2 RIB entry and generation boundary that `data`,
/// read as an MRT archive, replays to under the default limits has the same
/// observation (or the same error) built from its typed parts as from its
/// rendered envelope. Panics where they differ.
pub fn imported_mrt_updates_agree(data: &[u8]) {
    mrt_replay(data, &Limits::default(), &mut |imported| {
        let (typed, journal) = constructions(imported);
        assert_eq!(
            typed,
            journal,
            "typed and journalled MRT {} observations differ",
            imported.kind()
        );
    });
}

/// [`imported_mrt_updates_agree`] for `data` read as a BMP stream (UPDATEs
/// and generation boundaries).
pub fn imported_bmp_updates_agree(data: &[u8]) {
    bmp_replay(data, &Limits::default(), &mut |imported| {
        let (typed, journal) = constructions(imported);
        assert_eq!(
            typed,
            journal,
            "typed and journalled BMP {} observations differ",
            imported.kind()
        );
    });
}
