//! Repeated lookups against a single verified visibility pin.

use crate::document::{Session, SessionFilter};
use crate::{Catalog, Pin, View};
use pcap_evidence_core::Result;
use std::collections::BTreeMap;
use std::net::SocketAddr;

/// A detached snapshot. Reopen it to observe publication or recheck the files.
/// Only Catalog can construct the index, so its rows cannot change under it.
#[derive(Debug)]
pub struct Prepared {
    view: View,
    endpoints: BTreeMap<[SocketAddr; 2], Vec<usize>>,
    transports: BTreeMap<String, Vec<usize>>,
    members: BTreeMap<u32, Vec<usize>>,
}

impl Catalog<'_> {
    /// Check the entire projection once, including all non-matching histories.
    pub fn prepare(&self, pin: Option<Pin>) -> Result<Option<Prepared>> {
        Ok(self
            .query_matching(pin, &SessionFilter::default())?
            .map(Prepared::new))
    }

    /// The same for the committed history of this chain handle.
    pub fn prepare_committed(&self) -> Result<Prepared> {
        self.query_committed(&SessionFilter::default())
            .map(Prepared::new)
    }
}

impl Prepared {
    fn new(view: View) -> Self {
        let mut index = Self {
            view,
            endpoints: BTreeMap::new(),
            transports: BTreeMap::new(),
            members: BTreeMap::new(),
        };
        for (i, s) in index.view.sessions.iter().enumerate() {
            index.endpoints.entry(s.key.endpoints).or_default().push(i);
            index
                .transports
                .entry(s.key.transport.clone())
                .or_default()
                .push(i);
            for n in &s.members {
                index.members.entry(*n).or_default().push(i);
            }
        }
        index
    }

    pub fn view(&self) -> &View {
        &self.view
    }

    fn candidates(&self, filter: &SessionFilter) -> Box<dyn Iterator<Item = &Session> + '_> {
        let rows = &self.view.sessions;
        if let Some(id) = &filter.session {
            let hit = rows.binary_search_by(|s| s.identity.cmp(id)).ok();
            return Box::new(hit.into_iter().map(|i| &rows[i]));
        }
        let shortest = [
            filter.tuple.map(|key| self.endpoints.get(&key)),
            filter
                .transport
                .as_ref()
                .map(|key| self.transports.get(key)),
            filter.member.map(|n| self.members.get(&n)),
        ]
        .into_iter()
        .flatten()
        .map(|list| list.map(Vec::as_slice).unwrap_or_default())
        .min_by_key(|list| list.len());
        match shortest {
            Some(list) => Box::new(list.iter().map(|&i| &rows[i])),
            None => Box::new(rows.iter()),
        }
    }

    /// Visit hits in native identity order. All conditions apply to the same session.
    pub fn matching<'a>(&'a self, filter: &'a SessionFilter) -> impl Iterator<Item = &'a Session> {
        self.candidates(filter).filter(move |s| filter.matches(s))
    }
}
