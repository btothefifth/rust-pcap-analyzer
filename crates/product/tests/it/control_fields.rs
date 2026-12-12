//! Control metadata only. The test payloads carry no application content.
use pcap_evidence_product::protocols::{
    Protocol,
    Protocol::{Pptp, Telnet},
};
use pcap_evidence_testkit::hex::decode as hex;

fn scalar(p: Protocol, b: &[u8], name: &str, n: u32, start: usize, end: usize) {
    let d = p.decode(b).unwrap();
    let f = d.fields.iter().find(|f| f.name == name).unwrap();
    assert_eq!(f.value, n.to_string().into());
    assert_eq!(f.start..f.end, start..end);
    assert!(end <= d.consumed);
    assert_eq!(d.support, "implemented-partial");
}

#[test]
fn naws_uses_unescaped_values_and_original_wire_ranges() {
    for (body, width, height, split) in [
        ("0050 0018", 80, 24, 5),
        ("00ffff ffff01", 255, 0xff01, 6),
        ("ffffffff 0000", 65535, 0, 7),
    ] {
        let b = hex(&format!("fffa1f {body} fff0 fff1"));
        scalar(Telnet, &b, "window_width", width, 3, split);
        scalar(Telnet, &b, "window_height", height, split, b.len() - 4);
        let n = Telnet.decode(&b).unwrap().consumed;
        assert_eq!(n, b.len() - 2);
        assert_eq!(Telnet.decode(&b[n..]).unwrap().consumed, 2);
        for end in 0..n {
            assert!(Telnet.decode(&b[..end]).is_err());
        }
    }
    for body in ["", "003012", "0030120102"] {
        let d = Telnet.decode(&hex(&format!("fffa1f {body} fff0"))).unwrap();
        assert_eq!(d.issues, ["telnet_naws_length_mismatch"]);
        assert_eq!(d.support, "metadata-only");
        assert!(!d.fields.iter().any(|f| f.name.starts_with("window_")));
    }
    assert!(Telnet.decode(&hex("fffa1f 0030ff0a00 fff0")).is_err());
    let other = Telnet.decode(&hex("fffa18 00500018 fff0")).unwrap();
    assert!(!other.fields.iter().any(|f| f.name.starts_with("window_")));
}

#[test]
fn echo_control_length_bounds_the_body_even_when_another_unit_follows() {
    for (ty, body, valid) in [
        (5, "", true),
        (6, "01000000", true),
        (6, "02060000", true),
        (6, "02070000", false),
        (6, "01010000", false),
        (6, "01000001", false),
        (6, "02000000", false),
        (6, "03010000", false),
    ] {
        let n = if ty == 5 { 16 } else { 20 };
        let b = hex(&format!(
            "00{n:02x}0001 1a2b3c4d 00{ty:02x}0000 80000003 {body}"
        ));
        let d = Pptp.decode(&b).unwrap();
        assert_eq!(d.issues.is_empty(), valid);
        if valid {
            scalar(Pptp, &b, "echo_identifier", 0x80000003, 12, 16);
        }
        if ty == 6 {
            if !valid {
                assert_eq!(d.support, "metadata-only");
                assert_eq!(d.issues, ["pptp_echo_reply_fields_inconsistent"]);
            }
            for (name, value, start, end) in [
                ("result_code", b[16] as u16, 16, 17),
                ("error_code", b[17] as u16, 17, 18),
                ("echo_reserved", u16::from_be_bytes([b[18], b[19]]), 18, 20),
            ] {
                let field = d.fields.iter().find(|f| f.name == name).unwrap();
                assert_eq!(field.value, value.to_string().into());
                assert_eq!(field.start..field.end, start..end);
            }
        }
        for end in 0..n {
            assert!(Pptp.decode(&b[..end]).is_err());
        }
        let bytes = [hex("000c0001 1a2b3c4d 00050000"), b].concat();
        let short = Pptp.decode(&bytes).unwrap();
        assert_eq!(short.consumed, 12);
        assert_eq!(short.issues, ["pptp_echo_length_mismatch"]);
        assert!(!short.fields.iter().any(|f| f.name == "echo_identifier"));
        assert_eq!(Pptp.decode(&bytes[12..]).unwrap(), d);
    }
}

#[test]
fn only_exact_echo_layouts_receive_an_interpretation() {
    for (ty, body) in [
        (5, "80000003 00000000"),
        (6, "80000003"),
        (7, "80000003 01000000"),
    ] {
        let len = 12 + hex(body).len();
        let b = hex(&format!("{len:04x} 0001 1a2b3c4d {ty:04x} 0000 {body}"));
        let d = Pptp.decode(&b).unwrap();
        assert!(!d.fields.iter().any(|f| f.name == "echo_identifier"));
        assert_eq!(d.support, "metadata-only");
    }
    let b = hex("0014 0001 1a2b3c4d 0006 0000 80000003 0206 0000");
    scalar(Pptp, &b, "result_code", 2, 16, 17);
    scalar(Pptp, &b, "error_code", 6, 17, 18);
}
