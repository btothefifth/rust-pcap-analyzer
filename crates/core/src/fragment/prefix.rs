//! Prefix observation: classify a contiguous prefix and reuse the verdict.
use super::set::{append_contiguous, append_pending, update_metadata, Assembly, Key};
use super::FragmentReassembler;
use crate::provenance::PacketId;
use crate::wire::{Datagram, FragmentInfo};
use crate::Result;

/// Classifies the contiguous prefix of a fragment set while it is observed.
/// Both methods receive every packet contributing to the set.
pub trait PrefixInspector<V> {
    /// Classify an agreed prefix. Return the next contiguous length worth
    /// inspecting (None once more bytes cannot change the classification) and
    /// an optional verdict to reuse for identical offset-zero fragments. A
    /// fragment refused at the capacity limit may supply header evidence here;
    /// only a successful Complete outcome delivers a datagram to the caller.
    fn inspect(&mut self, prefix: &Datagram, packets: &[PacketId]) -> (Option<usize>, Option<V>);

    /// Classify the agreed prefix of a quarantined set, for loss attribution
    /// only. Return the next useful prefix length, or None when settled.
    fn inspect_disputed(&mut self, agreed: &Datagram, packets: &[PacketId]) -> Option<usize>;

    /// Whether this inspector classifies anything. An inactive inspector
    /// schedules no inspection, so a quarantined set retains no further
    /// bytes for it and a refused arrival is not previewed.
    fn active(&self) -> bool {
        true
    }
}

/// An inspector that classifies nothing: every prefix is settled at once.
pub struct NoInspection;

impl<V> PrefixInspector<V> for NoInspection {
    fn inspect(&mut self, _: &Datagram, _: &[PacketId]) -> (Option<usize>, Option<V>) {
        (None, None)
    }
    fn inspect_disputed(&mut self, _: &Datagram, _: &[PacketId]) -> Option<usize> {
        None
    }
    fn active(&self) -> bool {
        false
    }
}

impl<V> FragmentReassembler<V> {
    /// Last classification for this set. It describes previously inspected bytes.
    pub fn last_prefix_verdict(&self, datagram: &Datagram) -> Option<&V> {
        let info = datagram.fragment.as_ref()?;
        self.sets.get(&Key::new(datagram, info))?.verdict.as_ref()
    }
    /// Return the verdict for an identical offset-zero prefix in this set.
    /// The caller still submits the fragment for admission and accounting.
    pub fn cached_prefix(&self, datagram: &Datagram) -> Option<&V> {
        let info = datagram.fragment.as_ref()?;
        if info.offset != 0 || !info.more || datagram.ipv6 {
            return None;
        }
        self.sets
            .get(&Key::new(datagram, info))?
            .reusable_verdict(datagram, info)
    }
}

impl<V> Assembly<V> {
    pub(super) fn reusable_metadata(&self, d: &Datagram, info: &FragmentInfo) -> bool {
        self.verdict.is_some()
            && self.disputed_at.is_none()
            && !d.ipv6
            && info.offset == 0
            && info.more
            && d.protocol == self.prefix.protocol
            && d.network_header_len == self.prefix.network_header_len
            && d.ip_checksum == self.prefix.ip_checksum
            && d.checksum_context == self.prefix.checksum_context
            && self.end.is_none_or(|total| d.payload.len() < total)
            && d.payload.len() <= self.prefix.payload.len()
    }

    pub(super) fn reusable_verdict(&self, d: &Datagram, info: &FragmentInfo) -> Option<&V> {
        if self.reusable_metadata(d, info)
            && self.prefix.payload.data().starts_with(d.payload.data())
        {
            self.verdict.as_ref()
        } else {
            None
        }
    }

    /// A rejected arrival may close the gap inside a transport header. Inspect
    /// the available prefix once without retaining the arrival or delivering it.
    pub(super) fn inspect_refused(
        &self,
        mut arrival: Datagram,
        info: &FragmentInfo,
        end: usize,
        packets: &[PacketId],
        inspector: &mut dyn PrefixInspector<V>,
    ) -> Result<()> {
        let contiguous = self.prefix.payload.len();
        let extends = info.offset <= contiguous && end > contiguous;
        if !extends && info.more && info.offset != 0 {
            return Ok(());
        }
        let mut prefix = self.prefix.clone();
        update_metadata(&mut prefix, &arrival, info);
        if extends {
            append_contiguous(
                &mut prefix.payload,
                info.offset,
                std::mem::take(&mut arrival.payload),
            )?;
        }
        append_pending(&mut prefix.payload, 0, &self.parts, 65_535)?;
        if prefix.payload.is_empty() {
            return Ok(());
        }
        set_prefix_extent(&mut prefix, self.end.or((!info.more).then_some(end)));
        inspector.inspect(&prefix, packets);
        Ok(())
    }
}

pub(super) fn set_prefix_extent(prefix: &mut Datagram, end: Option<usize>) {
    if let Some(total) = end {
        prefix.fragment = None;
        prefix.declared_payload_len = total;
    } else {
        // At least one byte follows the contiguous part of an unfinished datagram.
        prefix.declared_payload_len = prefix.payload.len() + 1;
    }
}
