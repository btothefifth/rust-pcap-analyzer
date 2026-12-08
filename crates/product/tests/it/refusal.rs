//! Assertions on how an operation was refused, not only that it was.
use pcap_evidence_core::{ErrorCode, Result};

/// The code and field of a refusal; panics if the operation succeeded.
#[track_caller]
pub(crate) fn refusal<T>(result: Result<T>) -> (ErrorCode, &'static str) {
    match result {
        Ok(_) => panic!("expected a refusal"),
        Err(error) => (error.code, error.field),
    }
}
