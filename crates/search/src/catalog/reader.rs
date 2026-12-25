use super::*;
use crate::document::SessionFilter;
use pcap_evidence_export::selection::{Options, Selection};

/// A pin refers to a successful visibility swap. Possession of a staging
/// object or an unpublished manifest is insufficient.
/// Sequence 0 names a committed history instead. It has no place in the
/// visibility log, see [`Catalog::committed`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Pin {
    pub sequence: u64,
    pub manifest: Digest,
}
impl Pin {
    pub fn visibility(&self) -> Option<u64> {
        (self.sequence != 0).then_some(self.sequence)
    }
}
impl From<&Alias> for Pin {
    fn from(a: &Alias) -> Self {
        Self {
            sequence: a.sequence,
            manifest: a.manifest,
        }
    }
}
#[derive(Debug)]
pub struct View {
    pub pin: Pin,
    pub manifest: Manifest,
    pub sessions: Vec<document::Session>,
}
impl View {
    /// The segment describes its own bytes. The preceding committed
    /// position determines whether a midstream start follows a gap.
    pub fn follows_gap(&self, identity: &str) -> bool {
        let Some(session) = self.sessions.iter().find(|s| s.identity == identity) else {
            return false;
        };
        session.midstream
            && session
                .members
                .first()
                .and_then(|n| n.checked_sub(2))
                .and_then(|i| self.manifest.entries.get(i as usize))
                .is_some_and(|entry| {
                    entry.status == pcap_evidence_index::chain::cursor::Status::Gap
                })
    }
}
impl Catalog<'_> {
    pub(super) fn manifest(&self, alias: &Alias) -> Result<Manifest> {
        let bytes = self
            .db
            .read(&format!("manifests/{}", name(&alias.manifest)))?
            .ok_or_else(|| bad("projection_manifest"))?;
        let m = Manifest::parse(&bytes, alias.manifest, self.limits())?;
        let h = &self.chain.declaration().header;
        if m.capture_point != h.capture_point || m.epoch != h.epoch {
            return Err(bad("projection_chain"));
        }
        Ok(m)
    }
    fn visible(&self, a: &Alias) -> Result<Manifest> {
        let m = self.manifest(a)?;
        if m.indices().collect::<BTreeSet<_>>() != a.indices {
            return Err(bad("alias_membership"));
        }
        Ok(m)
    }
    pub fn projection(&self, pin: Pin) -> Result<Manifest> {
        let a = self.db.alias_at(pin.sequence)?;
        if a.manifest != pin.manifest {
            return Err(bad("projection_pin"));
        }
        self.visible(&a)
    }
    pub(super) fn collect(&self, parts: &[Part]) -> Result<Documents> {
        self.collect_with(parts, |id| self.db.documents(id))
    }
    fn collect_with(
        &self,
        parts: &[Part],
        load: impl Fn(Digest) -> Result<Documents>,
    ) -> Result<Documents> {
        let mut all = Collection::new(self.limits());
        for part in parts {
            let docs = load(part.id)?;
            part.check(&docs, self.limits())?;
            // One checked part already covers the complete byte and document limits.
            if parts.len() == 1 {
                return Ok(docs);
            }
            all.add(docs)?;
        }
        Ok(all.docs)
    }
    /// Select complete sessions while checking the same counts, digests,
    /// document shapes and histories as an unfiltered query.
    pub fn query_matching(&self, pin: Option<Pin>, filter: &SessionFilter) -> Result<Option<View>> {
        let (pin, manifest) = match pin {
            Some(p) => (p, self.projection(p)?),
            None => {
                let Some(a) = self.db.read_alias()? else {
                    return Ok(None);
                };
                (Pin::from(&a), self.visible(&a)?)
            }
        };
        self.view(pin, manifest, filter).map(Some)
    }
    fn view(&self, pin: Pin, manifest: Manifest, filter: &SessionFilter) -> Result<View> {
        let docs = self.collect_with(&manifest.parts, |id| self.db.sealed_batch(id))?;
        Ok(View {
            pin,
            manifest,
            sessions: document::summarize_matching(&docs, self.limits(), filter)?,
        })
    }

    /// The projection of the history this chain handle has committed. It
    /// follows from that history alone: not from how many steps published it,
    /// and not from anything a visibility log holds. So every earlier cursor
    /// stays readable beside later ones, and a rebuilt catalog names it with
    /// the same digest.
    pub fn committed(&self) -> Result<(Pin, Manifest)> {
        let (cursor, history) = self.history()?;
        let parts = history
            .entries
            .iter()
            .map(|e| {
                self.prepared(*e)?
                    .ok_or_else(|| bad("projection_unavailable"))
            })
            .collect::<Result<_>>()?;
        let manifest = self.describe(&cursor, history, parts);
        let pin = Pin {
            sequence: 0,
            manifest: hash(&manifest.bytes(self.limits())?),
        };
        Ok((pin, manifest))
    }
    pub fn query_committed(&self, filter: &SessionFilter) -> Result<View> {
        let (pin, manifest) = self.committed()?;
        self.view(pin, manifest, filter)
    }
    pub fn current(&self) -> Result<Option<Pin>> {
        self.db
            .read_alias()?
            .map(|a| self.visible(&a).map(|_| Pin::from(&a)))
            .transpose()
    }
    pub fn query(&self) -> Result<Option<View>> {
        self.query_matching(None, &SessionFilter::default())
    }
    pub fn query_at(&self, pin: Pin) -> Result<View> {
        self.query_matching(Some(pin), &SessionFilter::default())?
            .ok_or_else(|| bad("projection_pin"))
    }
    pub fn documents(&self, pin: Pin) -> Result<Documents> {
        self.collect(&self.projection(pin)?.parts)
    }

    /// A disposed projection is not needed for export. Its marker still
    /// identifies the exact input history accepted before disposal.
    pub fn selection(
        &self,
        pin: Pin,
        options: &Options,
        limits: &pcap_evidence_export::Limits,
    ) -> Result<Selection> {
        let m = self.projection(pin)?;
        self.select(&m, options, limits)
    }

    /// The same for the committed history of this chain handle.
    pub fn select_committed(
        &self,
        options: &Options,
        limits: &pcap_evidence_export::Limits,
    ) -> Result<(Pin, Selection)> {
        let (pin, m) = self.committed()?;
        Ok((pin, self.select(&m, options, limits)?))
    }

    fn select(
        &self,
        m: &Manifest,
        options: &Options,
        limits: &pcap_evidence_export::Limits,
    ) -> Result<Selection> {
        let history = self
            .chain
            .pin(m.revision, Some(m.cursor_sequence))?
            .active_history(self.limits().max_members)?;
        if history.entries != m.entries || history.last_page != m.last_page {
            return Err(bad("projection_history"));
        }
        Selection::chain(
            self.chain,
            m.revision,
            Some(m.cursor_sequence),
            options,
            limits,
        )
    }
}
