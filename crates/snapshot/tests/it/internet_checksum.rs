//! The incremental Internet checksum against an independent oracle.
use pcap_evidence_core::checksum::InternetChecksum;
use pcap_evidence_testkit::packet::internet_checksum as naive_checksum;

#[test]
fn incremental_checksum_matches_independent_oracle_for_every_split() {
    for length in 0..258 {
        let bytes: Vec<_> = (0..length).map(|n| ((n * 31 + 7) % 256) as u8).collect();
        for cut in 0..=length {
            let mut sum = InternetChecksum::new();
            sum.update(&bytes[..cut]);
            sum.update(&[]);
            sum.update(&bytes[cut..]);
            assert_eq!(
                sum.finish(),
                naive_checksum(&bytes),
                "length {length}, split {cut}"
            );
        }
    }
}

#[test]
fn checksum_odd_byte_survives_snapshot_and_empty_updates() {
    let mut sum = InternetChecksum::new();
    sum.update(&[0xab]);
    assert_eq!(sum.finish(), 0x54ff);
    sum.update(&[]);
    sum.update(&[0xcd]);
    assert_eq!(sum.finish(), 0x5432);
}
