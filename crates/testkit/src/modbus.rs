//! Modbus/TCP application data units.

/// MBAP header (transaction, protocol 0, length, unit) followed by `pdu`.
pub fn adu(transaction: u16, unit: u8, pdu: &[u8]) -> Vec<u8> {
    let length = u16::try_from(pdu.len() + 1).expect("Modbus PDU over 65534 bytes");
    let mut bytes = Vec::with_capacity(7 + pdu.len());
    bytes.extend_from_slice(&transaction.to_be_bytes());
    bytes.extend_from_slice(&[0, 0]);
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.push(unit);
    bytes.extend_from_slice(pdu);
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adu_matches_the_specification_example() {
        // Read holding registers, transaction 1, unit 1 (Modbus Messaging on TCP/IP).
        assert_eq!(
            adu(1, 1, &[3, 0, 0, 0, 1]),
            [0, 1, 0, 0, 0, 6, 1, 3, 0, 0, 0, 1]
        );
        assert_eq!(adu(0x1234, 0xff, &[]), [0x12, 0x34, 0, 0, 0, 1, 0xff]);
    }
}
