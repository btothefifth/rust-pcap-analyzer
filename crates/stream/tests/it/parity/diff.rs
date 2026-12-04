//! Compare two reduced views of one capture.
use super::view::*;
use std::collections::BTreeSet;

/// One subject on which the engines disagree. `None` means the engine reported nothing
/// for the subject.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Difference {
    pub facet: Facet,
    pub subject: Subject,
    pub snapshot: Option<Value>,
    pub stream: Option<Value>,
}

pub(super) struct Comparison {
    /// Subjects compared, including those that agreed.
    pub subjects: usize,
    pub differences: Vec<Difference>,
}

/// Set-valued facts are compared member by member: what both engines reported is
/// dropped and each side keeps only what the other lacks. An allowlist row therefore
/// pins exactly the disagreeing members, and an unrelated agreement on the same subject
/// cannot make a row stop matching.
fn one_sided<T: Ord + Clone>(
    snapshot: &BTreeSet<T>,
    stream: &BTreeSet<T>,
    wrap: fn(BTreeSet<T>) -> Value,
) -> (Option<Value>, Option<Value>) {
    let keep = |left: &BTreeSet<T>, right: &BTreeSet<T>| {
        let only: BTreeSet<T> = left.difference(right).cloned().collect();
        (!only.is_empty()).then(|| wrap(only))
    };
    (keep(snapshot, stream), keep(stream, snapshot))
}

pub(super) fn compare(snapshot: &Facts, stream: &Facts) -> Comparison {
    let outcome = (Facet::Outcome, Subject::Capture);
    let accepted = Some(&Value::Outcome(Outcome::Accepted));
    let (left, right) = (snapshot.get(&outcome), stream.get(&outcome));
    assert!(
        left.is_some() && right.is_some(),
        "every view has an outcome"
    );
    if left != accepted || right != accepted {
        // A rejecting engine has no other facts, so only the outcome is compared.
        let differences = if left == right {
            Vec::new()
        } else {
            vec![Difference {
                facet: Facet::Outcome,
                subject: Subject::Capture,
                snapshot: left.cloned(),
                stream: right.cloned(),
            }]
        };
        return Comparison {
            subjects: 1,
            differences,
        };
    }
    let keys: BTreeSet<_> = snapshot.keys().chain(stream.keys()).collect();
    let mut differences = Vec::new();
    for key in &keys {
        let (left, right) = (snapshot.get(key), stream.get(key));
        if left == right {
            continue;
        }
        let (left, right) = match (left, right) {
            (Some(Value::Names(a)), Some(Value::Names(b))) => one_sided(a, b, Value::Names),
            (Some(Value::Observations(a)), Some(Value::Observations(b))) => {
                one_sided(a, b, Value::Observations)
            }
            _ => (left.cloned(), right.cloned()),
        };
        differences.push(Difference {
            facet: key.0,
            subject: key.1.clone(),
            snapshot: left,
            stream: right,
        });
    }
    Comparison {
        subjects: keys.len(),
        differences,
    }
}
