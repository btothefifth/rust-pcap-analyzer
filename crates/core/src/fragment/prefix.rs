//! Prefix observation: classify a contiguous prefix and reuse the verdict.
use super::set::{append_contiguous, append_pending, update_metadata, Assembly, Key};
use super::FragmentReassembler;
use crate::provenance::PacketId;
use crate::wire::{Datagram, FragmentInfo};
use crate::Result;

/// The observed datagram prefix and all packets contributing to its fragment set.
pub type PrefixObserver<'a> = dyn FnMut(&Datagram, &[PacketId]) -> bool + 'a;

/// Returns the next contiguous length worth inspecting and an optional verdict
/// to reuse for identical offset-zero fragments.
pub type CachedPrefixObserver<'a, V> =
    dyn FnMut(&Datagram, &[PacketId]) -> (Option<usize>, Option<V>) + 'a;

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
        inspect: &mut CachedPrefixObserver<'_, V>,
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
        inspect(&prefix, packets);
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
