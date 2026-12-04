//! CIP Multiple Service rejections.
use super::*;

#[test]
fn cip_multiple_service_rejections_preserve_status_without_a_service_table() {
    use pcap_evidence_protocols::cip::depth as cip;
    let limits = Limits::default();
    for message in [&[0x8a, 0, 8, 0][..], &[0x8a, 0, 4, 1, 0x34, 0x12, 0xff][..]] {
        let decoded = cip::message(message, 40, &limits).unwrap();
        assert_eq!(
            member(&decoded, "general_status"),
            Some(&Json::from(message[2]))
        );
        assert!(member(&decoded, "services").is_none());
        let mut packet = vec![0; 40];
        packet[0] = 0x6f;
        packet[2..4].copy_from_slice(&(16 + message.len() as u16).to_le_bytes());
        packet[30] = 2; // Null address followed by unconnected data.
        packet[36..38].copy_from_slice(&0xb2u16.to_le_bytes());
        packet[38..40].copy_from_slice(&(message.len() as u16).to_le_bytes());
        packet.extend_from_slice(message);
        let report = cip::decode(&evidence(&packet, 1), &limits).unwrap();
        let data = member(field(&report, "cpf[1]"), "data").unwrap();
        assert_eq!(
            member(data, "general_status"),
            Some(&Json::from(message[2]))
        );
    }
    for status in [0, 0x1e] {
        let child_status = if status == 0 { 0 } else { 8 };
        let message = [
            0x8a,
            0,
            status,
            0,
            2,
            0,
            6,
            0,
            10,
            0,
            0x8e,
            0,
            0,
            0,
            0x8e,
            0,
            child_status,
            0,
        ];
        let decoded = cip::message(&message, 0, &limits).unwrap();
        let Json::Array(services) = member(&decoded, "services").unwrap() else {
            panic!("service table")
        };
        assert_eq!(services.len(), 2);
        assert_eq!(
            member(&services[1], "general_status"),
            Some(&Json::from(child_status))
        );
        assert!(cip::message(&[0x8a, 0, status, 0], 0, &limits).is_err());
    }
}
