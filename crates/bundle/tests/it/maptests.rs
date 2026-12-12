use pcap_evidence_bundle::{
    capture, mapped_capture,
    model::Maps,
    reference::{Kind, Reference},
    verify,
};
use pcap_evidence_core::{hex, json::Json};
use pcap_evidence_testkit::json;
const FC23: &[u8] = include_bytes!("../../../../fixtures/semantics/modbus_fc23_split.pcap");
const MODEL: &str = include_str!("../fixtures/fc23-map.json");

#[test]
fn fc23_uses_separate_read_and_write_scopes_and_reproduces_each_interpretation() {
    let maps = Maps::parse(MODEL).unwrap();
    let replay = || mapped_capture(FC23, None, false, &maps, "local");
    let plain = capture(FC23, None, false).unwrap();
    let set = replay().unwrap();
    let b = &set[0];
    let mapped = json::document(b.json().encode());
    let wire = json::document(plain[0].json().encode());
    for key in ["pairing", "fields", "observations", "undecoded", "packets"] {
        assert_eq!(mapped.at(key), wire.at(key));
    }
    let rows = mapped.array_at("interpretations");
    assert_eq!(rows.len(), 3);
    let mut refs = Vec::new();
    for (role, field, address, value) in [
        ("response", "pump_speed", 43981, "4660"),
        ("response", "target_speed", 43982, "22136"),
        ("request", "setpoint", 7, "39612"),
    ] {
        let item = rows.iter().find(|r| r.str_at("name") == field).unwrap();
        assert_eq!(item.str_at("role"), role);
        assert_eq!(item.str_at("value"), value);
        assert_eq!(item.at("address").as_u64(), Some(address));
        let id = hex::decode_array(item.str_at("reference")).unwrap();
        let Reference::Derived(d) = &b.references()[&id] else {
            panic!()
        };
        assert_eq!(d.kind, Kind::Interpretation);
        assert_eq!(d.model.as_ref().unwrap().version, "1");
        let word = b
            .fields()
            .iter()
            .find(|f| f.address == Some(address as u32))
            .unwrap();
        assert_eq!(d.inputs, [word.reference, word.address_reference.unwrap()]);
        refs.push(Json::string(hex::encode(&id)));
    }
    let req = Json::object([
        ("bundle_sha256", hex::encode(&b.digest()).into()),
        ("references", Json::array(refs)),
        ("bases", Json::array(["reproduced_derivation".into()])),
    ]);
    let run = |mapped| {
        verify::check(
            b,
            &req.encode(),
            &Default::default(),
            FC23.len() as u64,
            || {
                if mapped {
                    replay()
                } else {
                    capture(FC23, None, false)
                }
            },
        )
        .unwrap()
        .encode()
    };
    assert_eq!(run(true).matches("\"outcome\":\"verified\"").count(), 3);
    assert_eq!(run(false).matches("register_map").count(), 3);
}
