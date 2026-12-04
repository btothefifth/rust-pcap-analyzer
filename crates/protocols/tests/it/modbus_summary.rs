//! The snapshot correlator projects typed summaries; the stream plugin API
//! projects their `modbus-pdu-v2:` tokens. Both must give the same answer for
//! every pair, including pairs no correlator would form.
use pcap_evidence_core::json::Json;
use pcap_evidence_protocols::modbus::{
    fields::compatibility_matches, mismatch_fields, pair_projection, transaction::Summary,
};
use pcap_evidence_protocols::transaction::Verdict;

fn corpus() -> Vec<Summary> {
    let read = |function, start, count| Summary::Read {
        function,
        start,
        count,
    };
    let data = |function, bytes, last| Summary::Data {
        function,
        bytes,
        last,
    };
    vec![
        read(1, 0, 8),
        read(1, 5, 9),
        read(2, 0, 16),
        read(3, 0, 10),
        read(4, 1, 125),
        read(23, 0, 2),
        read(3, 0, 0),
        data(1, 1, 0xff),
        data(1, 2, 1),
        data(2, 2, 0),
        data(3, 20, 0),
        data(4, 250, 0),
        data(23, 4, 0),
        Summary::Write(6, 1, 2),
        Summary::Write(6, 1, 3),
        Summary::Write(6, 2, 3),
        Summary::Write(16, 1, 2),
        Summary::Write(16, 2, 2),
        Summary::Write(5, 1, 0xff00),
        Summary::FileEcho([[1; 32], [2; 32], [3; 32], [4; 32]]),
        Summary::FileEcho([[1; 32], [9; 32], [3; 32], [8; 32]]),
        Summary::Mask(1, 2, 3),
        Summary::Mask(1, 2, 4),
        Summary::Mask(9, 9, 9),
        Summary::FileLengths(vec![1, 2]),
        Summary::FileLengths(vec![2, 1]),
        Summary::FileLengths(vec![]),
        Summary::DeviceRequest(1, 0),
        Summary::DeviceRequest(4, 5),
        Summary::DeviceRequest(2, 3),
        Summary::DevicePage(1, vec![0, 1, 2]),
        Summary::DevicePage(4, vec![5]),
        Summary::DevicePage(2, vec![0, 1]),
        Summary::DevicePage(2, vec![3]),
        Summary::DevicePage(1, vec![]),
        Summary::Fifo,
        Summary::Exception,
    ]
}

#[test]
fn typed_summaries_and_their_tokens_project_identically() {
    let corpus = corpus();
    let mut compatible = 0;
    let mut mappings = 0;
    for a in &corpus {
        for b in &corpus {
            let (x, y) = (a.clone().token(), b.clone().token());
            assert_eq!(a.compatible(b), compatibility_matches(&x, &y), "{x} {y}");
            assert_eq!(a.disagreeing_fields(b), mismatch_fields(&x, &y), "{x} {y}");
            let typed = a.read_mapping(b, Verdict::Pair, Json::from("q"), Json::from("r"));
            assert_eq!(
                typed,
                pair_projection(&x, &y, Verdict::Pair, Json::from("q"), Json::from("r")),
                "{x} {y}"
            );
            compatible += usize::from(a.compatible(b));
            mappings += usize::from(typed.is_some());
        }
    }
    // The corpus exercises both outcomes of each rule.
    assert!(compatible > corpus.len() && compatible < corpus.len() * corpus.len());
    assert!(mappings >= 5);
}
