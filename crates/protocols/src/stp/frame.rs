//! Spanning-tree BPDU framing.
use super::{Bpdu, Message, Value};
use crate::{
    framing::{admit, bad, service::add, Frame},
    report::digest,
};
use pcap_evidence_core::{hex, json::Json, Result};

pub fn stp(b: &[u8]) -> Result<Frame> {
    admit(b)?;
    let message = Message::read(b)?;
    if message.kind.is_none() {
        return Err(bad("stp", "unsupported BPDU variant"));
    }
    let end = message.bytes.len();
    let mut frame = Frame::new(end);
    message.fields(|name, field, range| {
        let (key, value) = match field {
            Value::Unsigned(value) => (name, value.to_string().into()),
            Value::InstanceCount(value) => (name, value.to_string().into()),
            Value::Flag(set) => (name, u8::from(set).to_string().into()),
            Value::Timer(ticks, value) => (ticks, value.to_string().into()),
            Value::Bridge(bytes) | Value::Digest(bytes) => (name, hex::encode(bytes).into()),
            Value::Name(bytes) => ("mst_configuration_name_sha256", digest(bytes)),
        };
        add(&mut frame, key, value, range.start, range.end);
        Ok(())
    })?;
    if message.count != 0 {
        add(
            &mut frame,
            "mst_instances",
            Json::array(message.instances().map(|(_, value)| value)),
            Bpdu::MultipleInstance.fixed_len(),
            end,
        );
    }
    for (code, _) in message.issues() {
        if !frame.issues.contains(&code) {
            frame.issues.push(code);
        }
    }
    if frame.issues.is_empty() {
        frame.support = "implemented-partial";
    }
    Ok(frame)
}
