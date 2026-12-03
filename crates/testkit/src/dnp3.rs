//! DNP3 link-layer frames with a CRC written independently of the production one.

/// CRC-16/DNP. The polynomial is applied most-significant-bit first to bit-reversed input
/// and the result is reversed back; production uses a reflected shift register instead.
pub fn crc(bytes: &[u8]) -> u16 {
    let mut register = 0u16;
    for byte in bytes {
        register ^= u16::from(byte.reverse_bits()) << 8;
        for _ in 0..8 {
            register = if register & 0x8000 != 0 {
                (register << 1) ^ 0x3d65
            } else {
                register << 1
            };
        }
    }
    (!register).reverse_bits()
}

/// One link frame: the ten-byte header block, then `user` in blocks of up to sixteen
/// bytes, each block followed by its CRC. `user` is at most 250 bytes.
pub fn link_frame(control: u8, destination: u16, source: u16, user: &[u8]) -> Vec<u8> {
    assert!(
        user.len() <= 250,
        "a DNP3 link frame carries at most 250 user bytes"
    );
    let mut frame = vec![0x05, 0x64, (user.len() + 5) as u8, control];
    frame.extend_from_slice(&destination.to_le_bytes());
    frame.extend_from_slice(&source.to_le_bytes());
    let header_crc = crc(&frame);
    frame.extend_from_slice(&header_crc.to_le_bytes());
    for block in user.chunks(16) {
        frame.extend_from_slice(block);
        frame.extend_from_slice(&crc(block).to_le_bytes());
    }
    frame
}

/// [`link_frame`] with control 0xc4: unconfirmed user data from the master.
pub fn user_data_frame(user: &[u8], source: u16, destination: u16) -> Vec<u8> {
    link_frame(0xc4, destination, source, user)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    #[test]
    fn crc_matches_the_published_check_value() {
        assert_eq!(crc(b"123456789"), 0xea82);
        assert_eq!(crc(&[]), 0xffff);
    }

    #[test]
    fn link_frame_matches_a_published_request() {
        // The commonly cited "read class 0" style header: 05 64 05 c0 01 00 00 04 e9 21 is
        // a link-status request from 1024 to 1 with a known header CRC.
        assert_eq!(
            hex::encode(&link_frame(0xc0, 1, 1024, &[])),
            "056405c001000004e921"
        );
    }

    #[test]
    fn user_data_is_split_into_checked_blocks() {
        let user: Vec<u8> = (0..20).collect();
        let frame = user_data_frame(&user, 2, 1);
        assert_eq!(&frame[..8], &[0x05, 0x64, 25, 0xc4, 1, 0, 2, 0]);
        assert_eq!(frame.len(), 10 + 16 + 2 + 4 + 2);
        assert_eq!(&frame[8..10], &crc(&frame[..8]).to_le_bytes());
        assert_eq!(&frame[10..26], &user[..16]);
        assert_eq!(&frame[26..28], &crc(&user[..16]).to_le_bytes());
        assert_eq!(&frame[28..32], &user[16..]);
        assert_eq!(&frame[32..], &crc(&user[16..]).to_le_bytes());
    }
}
