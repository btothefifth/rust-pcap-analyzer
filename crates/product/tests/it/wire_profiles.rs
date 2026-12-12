use pcap_evidence_product::protocols::Protocol;
use pcap_evidence_testkit::{json, sha256};

fn fields(protocol: Protocol, b: &[u8]) -> json::Value {
    let d = protocol.decode(b).unwrap();
    assert_eq!(d.consumed, b.len());
    let parsed = json::document(d.json().encode_bounded(262144).unwrap());
    let fields = parsed.at("fields");
    for r in parsed.array_at("field_ranges") {
        let offset = r.dec_at("start") as usize..r.dec_at("end") as usize;
        let name = r.str_at("name");
        assert!(
            offset.start <= offset.end && offset.end <= b.len(),
            "{name}"
        );
        if name.ends_with("_sha256") {
            assert_eq!(fields.str_at(name), sha256::hex(&b[offset]));
        }
    }
    fields.clone()
}

#[cfg(feature = "extensions")]
mod tftp {
    use super::{fields, Protocol::Tftp};
    use pcap_evidence_testkit::sha256;

    #[test]
    fn request_and_oack_options_are_bounded_and_case_insensitive() {
        let msg=b"\x00\x01example\x00Octet\x00BlkSIZE\x0065464\x00timeOUT\x00255\x00tsize\x000\x00windowsize\x0065535\x00extra\x00hidden\x00";
        let f = fields(Tftp, msg);
        assert_eq!(f.str_at("filename_sha256"), sha256::hex(b"example"));
        assert_eq!(f.str_at("mode"), "octet");
        assert_eq!(f.dec_at("block_size"), 65464);
        assert_eq!(f.dec_at("timeout_seconds"), 255);
        assert_eq!(f.dec_at("transfer_size"), 0);
        assert_eq!(f.dec_at("window_size"), 65535);
        assert_eq!(f.dec_at("option_count"), 5);
        assert_eq!(f.dec_at("unknown_option_count"), 1);
        let encoded = Tftp
            .decode(msg)
            .unwrap()
            .json()
            .encode_bounded(32768)
            .unwrap();
        let s = encoded.as_str();
        assert!(!s.contains("example") && !s.contains("hidden"));
        let reply = fields(Tftp, b"\x00\x06tsize\x002048\x00blksize\x008\x00");
        assert_eq!(reply.dec_at("transfer_size"), 2048);
        assert_eq!(reply.dec_at("block_size"), 8);
        for bad in [
            "blksize\x007\0",
            "blksize\x0065465\0",
            "timeout\x000\0",
            "timeout\x00256\0",
            "windowsize\x000\0",
            "windowsize\x0065536\0",
            "tsize\0+5\0",
            "tsize\x00-1\0",
            "tsize\x0018446744073709551616\0",
            "x\0a\0X\0b\0",
            "x\0",
            "tsize\x001",
            "",
        ] {
            let b = [b"\x00\x06".as_slice(), bad.as_bytes()].concat();
            assert!(Tftp.decode(&b).is_err(), "{bad}");
        }
        let mut packet = b"\x00\x01example\0octet\0tsize\x0042\0".to_vec();
        assert!(Tftp.decode(&packet).is_err());
        packet[1] = 2;
        assert_eq!(fields(Tftp, &packet).dec_at("transfer_size"), 42);
    }

    #[test]
    fn size_limits_apply_to_whole_requests_and_data_octets_separately() {
        let mut req = [b"\x00\x01".as_slice(), &[b'x'; 503], b"\0octet\0"].concat();
        assert_eq!(req.len(), 512);
        assert_eq!(fields(Tftp, &req).dec_at("filename_length"), 503);
        req.insert(2, b'y');
        assert!(Tftp.decode(&req).is_err());
        let mut data = vec![0, 3, 0, 0];
        assert_eq!(fields(Tftp, &data).dec_at("data_length"), 0);
        data.resize(4 + 65464, 0);
        assert_eq!(fields(Tftp, &data).dec_at("data_length"), 65464);
        data.push(0);
        assert!(Tftp.decode(&data).is_err());
        assert!(Tftp.decode(b"\0\x05\0\x08bad\0extra\0").is_err());
        let mut ack = vec![0, 6];
        for n in 0..32 {
            ack.extend(format!("x{n}\0ok\0").bytes())
        }
        assert_eq!(fields(Tftp, &ack).dec_at("option_count"), 32);
        ack.extend(b"another\0ok\0");
        assert!(Tftp.decode(&ack).is_err());
    }
}

#[cfg(feature = "industrial-full")]
mod synchrophasor {
    use super::{fields, Protocol::Synchrophasor as P};
    use pcap_evidence_core::ErrorCode;
    use pcap_evidence_protocols::framing::crc16;
    use pcap_evidence_testkit::{hex::decode as hex, sha256};

    fn frame(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut b = hex("aa31 0000 004d 6553f101 31001000");
        b[1] = kind;
        b[2..4].copy_from_slice(&((16 + body.len()) as u16).to_be_bytes());
        b.extend(body);
        let crc = crc16(&b, 0x1021, 0xffff, false, 0);
        b.extend(crc.to_be_bytes());
        b
    }

    fn config(count: u16) -> Vec<u8> {
        let mut b = hex("000f4240");
        b.extend(count.to_be_bytes());
        for i in 0..count {
            b.extend(b"Station         ");
            b.extend((i + 1).to_be_bytes());
            b.extend(hex("0003 0001 0000 0000"));
            b.extend(b"Voltage         ");
            b.extend(hex("00002710 0001 0007"));
        }
        b.extend((-2i16).to_be_bytes());
        b
    }

    #[test]
    fn two_units_same_offsets_over_tcp_and_udp() {
        for tag in [0x21, 0x22, 0x31, 0x32] {
            let b = frame(tag, &config(2));
            let f = fields(P, &b);
            assert_eq!(
                P.decode(&b).unwrap().json(),
                P.decode_datagram(&b).unwrap().json()
            );
            assert_eq!(f.dec_at("pmu_count"), 2);
            assert_eq!(f.dec_at("time_base"), 1_000_000);
            assert_eq!(f.dec_at("leap_second_pending"), 1);
            assert_eq!(f.dec_at("leap_second_occurred"), 1);
            assert_eq!(f.dec_at("time_quality_code"), 1);
            assert_eq!(f.dec_at("fraction_count"), 4096);
            assert_eq!(f.str_at("data_rate"), "-2");
            let units = f.array_at("phasor_units");
            assert_eq!(units.len(), 2);
            for (i, unit) in units.iter().enumerate() {
                assert_eq!(unit.dec_at("start") as usize, 20 + i * 50);
                assert_eq!(unit.dec_at("end") as usize, 70 + i * 50);
                assert_eq!(unit.u64_at("id_code"), i as u64 + 1);
                assert_eq!(unit.u64_at("nominal_frequency_hz"), 50);
                assert_eq!(unit.u64_at("configuration_change_count"), 7);
                assert!(unit.bool_at("polar") && unit.bool_at("phasors_float"));
                assert!(!unit.bool_at("frequency_float"));
                for r in unit.array_at("field_ranges") {
                    let name = r.str_at("name");
                    let offsets = r.dec_at("start") as usize..r.dec_at("end") as usize;
                    assert!(
                        offsets.start >= 20 + i * 50
                            && offsets.end <= 70 + i * 50
                            && !offsets.is_empty()
                    );
                    if name.ends_with("_sha256") {
                        assert_eq!(unit.str_at(name), sha256::hex(&b[offsets]));
                    }
                }
            }
        }
    }

    #[test]
    fn configuration_admission_keeps_outer_framing_distinct_from_internal_counts() {
        let c = config(2);
        let mut b = frame(0x32, &c);
        for cut in 0..b.len() {
            assert_eq!(P.decode(&b[..cut]).unwrap_err().code, ErrorCode::Truncated);
        }
        b[30] ^= 1;
        assert_eq!(P.decode(&b).unwrap_err().code, ErrorCode::Checksum);
        for cut in 0..c.len() {
            let truncated = frame(0x32, &c[..cut]);
            let msg = P.decode(&truncated).unwrap();
            assert!(msg.issues.contains(&"invalid_configuration_extent"));
            assert!(!msg.fields.iter().any(|f| f.name == "phasor_units"));
        }
        let mut invalid = c;
        invalid[30..32].copy_from_slice(&[0xff, 0xff]);
        let trailing = frame(0x41, &[0, 5]);
        let data = [frame(0x31, &invalid), trailing.clone()].concat();
        let msg = P.decode(&data).unwrap();
        assert!(msg.issues.contains(&"invalid_configuration_extent"));
        assert_eq!(fields(P, &data[msg.consumed..]).dec_at("command_word"), 5);
        assert_eq!(
            fields(P, &frame(0x31, &config(64)))
                .array_at("phasor_units")
                .len(),
            64
        );
        assert_eq!(
            P.decode(&frame(0x31, &config(65))).unwrap().issues,
            ["configuration_pmu_limit"]
        );
    }
}
