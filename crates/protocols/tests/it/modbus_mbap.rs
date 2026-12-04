use pcap_evidence_protocols::modbus::mbap::{self, Defect, Mbap};
use pcap_evidence_protocols::{Framer, Framing};

#[test]
fn fewer_than_six_bytes_need_the_header_whatever_they_hold() {
    for n in 0..mbap::HEADER_LEN {
        let bytes = [0xff; 6];
        assert_eq!(
            Mbap.frame(&bytes[..n]),
            Framing::NeedMore {
                minimum_total: mbap::HEADER_LEN
            }
        );
    }
}

#[test]
fn protocol_id_is_checked_before_length() {
    assert_eq!(
        mbap::frame(&[0, 1, 0, 1, 0, 0]),
        Framing::Invalid(Defect::ProtocolId)
    );
    assert_eq!(
        mbap::frame(&[0, 1, 1, 0, 0, 6]),
        Framing::Invalid(Defect::ProtocolId)
    );
    for length in [0u16, 1, 255, 0xffff] {
        let [hi, lo] = length.to_be_bytes();
        assert_eq!(
            mbap::frame(&[0, 1, 0, 0, hi, lo]),
            Framing::Invalid(Defect::Length),
            "{length}"
        );
    }
}

#[test]
fn a_valid_header_reports_the_whole_adu_length() {
    let adu = [0, 1, 0, 0, 0, 6, 1, 3, 0, 8, 0, 1];
    for n in mbap::HEADER_LEN..adu.len() {
        assert_eq!(
            mbap::frame(&adu[..n]),
            Framing::NeedMore { minimum_total: 12 }
        );
    }
    assert_eq!(mbap::frame(&adu), Framing::Unit { length: 12 });
    let mut two = adu.to_vec();
    two.extend_from_slice(&adu);
    assert_eq!(mbap::frame(&two), Framing::Unit { length: 12 });
    assert_eq!(
        mbap::frame(&[0, 0, 0, 0, 0, 254]),
        Framing::NeedMore { minimum_total: 260 }
    );
    assert_eq!(
        mbap::frame(&[0, 0, 0, 0, 0, 2, 1, 1]),
        Framing::Unit { length: 8 }
    );
}
