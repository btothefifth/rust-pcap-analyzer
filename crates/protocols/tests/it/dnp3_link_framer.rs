use pcap_evidence_protocols::dnp3::link::{frame_length, LinkDefect, LinkFramer};
use pcap_evidence_protocols::{Framer, Framing};
use pcap_evidence_testkit::dnp3::user_data_frame;

#[test]
fn link_framer_finds_the_boundary_from_the_checked_header() {
    let frame = user_data_frame(
        &[0xc0, 0xc0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14],
        1,
        2,
    );
    let total = frame_length(frame[2]).unwrap();
    assert_eq!(frame_length(4), None);
    assert_eq!(frame.len(), total);
    for n in 0..10 {
        assert_eq!(
            LinkFramer.frame(&frame[..n]),
            Framing::NeedMore { minimum_total: 10 }
        );
    }
    for n in 10..total {
        assert_eq!(
            LinkFramer.frame(&frame[..n]),
            Framing::NeedMore {
                minimum_total: total
            }
        );
    }
    let mut two = frame.clone();
    two.extend_from_slice(&frame);
    assert_eq!(LinkFramer.frame(&two), Framing::Unit { length: total });

    let mut start = frame.clone();
    start[1] = 0x65;
    assert_eq!(
        LinkFramer.frame(&start),
        Framing::Invalid(LinkDefect::Start)
    );
    let mut length = frame.clone();
    length[2] = 4;
    assert_eq!(
        LinkFramer.frame(&length),
        Framing::Invalid(LinkDefect::Length)
    );
    let mut crc = frame.clone();
    crc[8] ^= 1;
    assert_eq!(
        LinkFramer.frame(&crc),
        Framing::Invalid(LinkDefect::HeaderCrc)
    );
    // Data-block CRCs are the decoder's job, not the framer's.
    let mut data = frame;
    let last = data.len() - 1;
    data[last] ^= 1;
    assert_eq!(LinkFramer.frame(&data), Framing::Unit { length: total });
}
