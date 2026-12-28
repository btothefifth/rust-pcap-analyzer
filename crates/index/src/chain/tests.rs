use super::*;
use crate::ObjectIdentity;
use declaration::{Header, LogicalInterface, Mapping};
use pcap_evidence_testkit::scratch::Scratch;
use std::fs;

const CAPTURE: &[u8] = include_bytes!("../../../../fixtures/semantics/modbus_fc23_split.pcap");

fn chain(root: &Path) -> Chain {
    let object = |version: &str| ObjectIdentity {
        store: "local".into(),
        key: "capture".into(),
        version: version.into(),
    };
    let mapping = Mapping {
        section: 0,
        interface: 0,
        logical: 12,
    };
    let declaration = Declaration {
        header: Header {
            capture_point: "tap".into(),
            epoch: [7; 32],
            interfaces: vec![LogicalInterface {
                id: 12,
                link_type: 1,
                name: None,
            }],
        },
        members: vec![Member {
            sequence: 1,
            object: object("v1"),
            expected_sha256: None,
            mappings: vec![mapping],
        }],
    };
    Chain::open(root, declaration, IndexConfig::new(object("v"))).unwrap()
}

/// Prepare the member with something wrong in its checkpoint, as an earlier program could leave
/// it. It is ready, but nobody has committed it.
fn leave(chain: &Chain, source: &Path, spoil: impl Fn(&mut Carry), version: Option<u16>) {
    let context = chain.ctx(1, 1, None).unwrap();
    let state = Carry::new(&chain.profile);
    let made = chain.generate(&context, state, Some(source), &mut |_| {});
    let mut made = made.unwrap();
    let dir = &made.stage.dir;
    fs::remove_file(dir.join(CHECKPOINT)).unwrap();
    let receipt = fs::read_to_string(dir.join(BINDING)).unwrap();
    fs::remove_file(dir.join(BINDING)).unwrap();
    spoil(&mut made.state);
    let digest = made.source.map(|(_, digest)| digest);
    let mut entry = context
        .save(dir, &made.state, digest, false, 0, &mut |_| {})
        .unwrap();
    if let Some(version) = version {
        let path = dir.join(CHECKPOINT);
        let mut bytes = fs::read(&path).unwrap();
        bytes[8..10].copy_from_slice(&version.to_le_bytes());
        fs::write(&path, &bytes).unwrap();
        let (old, new) = (entry.checkpoint, sealed::digest(&[&bytes]));
        let receipt = receipt.replace(&hex::encode(&old), &hex::encode(&new));
        fs::write(dir.join(BINDING), &receipt).unwrap();
        (entry.checkpoint, entry.receipt) = (new, sealed::digest(&[receipt.as_bytes()]));
    }
    for folder in ["prepared", "ready"] {
        create_durable(&chain.root.join(folder)).unwrap();
    }
    fs::rename(dir, chain.path(entry)).unwrap();
    let marker = hex::encode(&context.run(false).unwrap());
    let record = [entry.receipt, entry.checkpoint].concat();
    fs::write(chain.root.join("ready").join(marker), record).unwrap();
}

/// A checkpoint that nobody can go on from was never committed. The program that can write a good
/// one makes the member again, and does not stop for good at what is there.
#[test]
fn a_prepared_state_that_cannot_be_read_is_made_again() {
    let root = Scratch::new("chain-unreadable");
    let source = root.write("1.pcap", CAPTURE);
    let chain = chain(&root);
    // It has more TCP segments than packets.
    leave(&chain, &source, |state| state.through = 1, None);
    assert!(chain.prepare(1, &source).unwrap().commit().unwrap());
    assert_eq!(chain.verify(|_| Ok(source.clone())).unwrap(), 1);
}

/// Anything else that is wrong with it is not repaired, because somebody can have changed it. That
/// a newer program wrote it is said in so many words.
#[test]
fn a_checkpoint_of_a_newer_program_is_refused_as_that() {
    let root = Scratch::new("chain-newer");
    let source = root.write("1.pcap", CAPTURE);
    let chain = chain(&root);
    leave(&chain, &source, |_| {}, Some(3));
    let error = chain.prepare(1, &source).err().unwrap();
    assert_eq!(
        (error.code, error.field),
        (ErrorCode::UnsupportedVersion, "checkpoint_version")
    );
    let ready = fs::read_dir(root.join("ready")).unwrap();
    assert_eq!(ready.count(), 1);
}
