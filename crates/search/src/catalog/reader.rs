use super::*;
use pcap_evidence_export::selection::{Options, Selection};

/// A pin refers to a successful visibility swap. Possession of a staging
/// object or an unpublished manifest is insufficient.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Pin {
    pub sequence: u64,
    pub manifest: Digest,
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
        let mut all = Collection::new(self.limits());
        for part in parts {
            let docs = self.db.documents(part.id)?;
            part.check(&docs, self.limits())?;
            all.add(docs)?;
        }
        Ok(all.docs)
    }
    fn view(&self, pin: Pin, manifest: Manifest) -> Result<View> {
        let docs = self.collect(&manifest.parts)?;
        Ok(View {
            pin,
            manifest,
            sessions: document::summarize(&docs, self.limits())?,
        })
    }
    pub fn current(&self) -> Result<Option<Pin>> {
        self.db
            .read_alias()?
            .map(|a| self.visible(&a).map(|_| Pin::from(&a)))
            .transpose()
    }
    pub fn query(&self) -> Result<Option<View>> {
        self.db
            .read_alias()?
            .map(|a| self.view(Pin::from(&a), self.visible(&a)?))
            .transpose()
    }
    pub fn query_at(&self, pin: Pin) -> Result<View> {
        self.view(pin, self.projection(pin)?)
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
