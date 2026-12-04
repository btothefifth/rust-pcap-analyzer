//! Decoded DNP3 evidence is opaque (AD-5).
//!
//! [`Dnp3Result`](super::Dnp3Result), [`LinkFrame`](super::LinkFrame),
//! [`ApplicationFragment`](super::ApplicationFragment) and
//! [`ApplicationMessage`](super::ApplicationMessage) are built only by
//! [`decode`](super::decode). Their fields are private, so a consumer cannot
//! hand the correlators a result whose metadata, frame indices or source spans
//! disagree with the decoded bytes. Before P5.2 these fields were public, the
//! workflow and confirmation code re-verified every one of them, and snapshot
//! tests forged them. Each block below fails to compile; the comment names the
//! tests that forged that field and that these blocks replace.
//!
//! Reading through the accessors compiles:
//!
//! ```
//! use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! fn read(r: &Dnp3Result) -> usize {
//!     let f: Option<&ApplicationFragment> = r.fragments().first();
//!     let l: Option<&LinkFrame> = r.frames().first();
//!     let m: Option<&ApplicationMessage> = r.messages().first();
//!     f.map_or(0, |f| f.raw().len() + usize::from(f.class() == MessageClass::Request))
//!         + l.map_or(0, |l| l.raw().len())
//!         + m.map_or(0, |m| m.packets().len())
//! }
//! assert_eq!(read(&Dnp3Result::default()), 0);
//! ```
//!
//! ## `Dnp3Result`
//!
//! `frames` replaces `dnp3_confirmations::reused_frame_indices_and_post_fin_duplicates_cannot_be_laundered`, `dnp3_workflow::complete_message_pairing_rejects_duplicate_frame_refs_and_post_fin_clones`.
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(r: &mut Dnp3Result) {
//!     r.frames.push(r.frames[0].clone());
//! }
//! ```
//!
//! `fragments`:
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(r: &mut Dnp3Result) {
//!     r.fragments.clear();
//! }
//! ```
//!
//! `messages`:
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(r: &mut Dnp3Result) {
//!     r.messages.clear();
//! }
//! ```
//!
//! `issues`:
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(r: &mut Dnp3Result) {
//!     r.issues.clear();
//! }
//! ```
//!
//! `rejected_link_ranges`:
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(r: &mut Dnp3Result) {
//!     r.rejected_link_ranges.clear();
//! }
//! ```
//!
//! ## `ApplicationFragment`
//!
//! `source` replaces `dnp3_confirmations::every_public_fragment_metadata_field_is_rechecked_for_both_participants`.
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(f: &mut ApplicationFragment) {
//!     f.source ^= 1;
//! }
//! ```
//!
//! `destination` replaces `dnp3_confirmations::every_public_fragment_metadata_field_is_rechecked_for_both_participants`.
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(f: &mut ApplicationFragment) {
//!     f.destination ^= 1;
//! }
//! ```
//!
//! `control` replaces `dnp3_confirmations::every_public_fragment_metadata_field_is_rechecked_for_both_participants`.
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(f: &mut ApplicationFragment) {
//!     f.control ^= 1;
//! }
//! ```
//!
//! `function` replaces `dnp3_confirmations::every_public_fragment_metadata_field_is_rechecked_for_both_participants`, `dnp3_confirmations::public_apdu_role_rewrite_cannot_hide_a_duplicate_confirm_from_verification`.
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(f: &mut ApplicationFragment) {
//!     f.function = 1;
//! }
//! ```
//!
//! `sequence` replaces `dnp3_confirmations::every_public_fragment_metadata_field_is_rechecked_for_both_participants`.
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(f: &mut ApplicationFragment) {
//!     f.sequence ^= 1;
//! }
//! ```
//!
//! `class` replaces `dnp3_confirmations::every_public_fragment_metadata_field_is_rechecked_for_both_participants`, `dnp3_confirmations::public_apdu_role_rewrite_cannot_hide_a_duplicate_confirm_from_verification`.
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(f: &mut ApplicationFragment) {
//!     f.class = MessageClass::Unknown;
//! }
//! ```
//!
//! `iin` replaces `dnp3_confirmations::every_public_fragment_metadata_field_is_rechecked_for_both_participants`.
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(f: &mut ApplicationFragment) {
//!     f.iin = Some(9);
//! }
//! ```
//!
//! `first` replaces `dnp3_confirmations::every_public_fragment_metadata_field_is_rechecked_for_both_participants`.
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(f: &mut ApplicationFragment) {
//!     f.first = !f.first();
//! }
//! ```
//!
//! `final_fragment` replaces `dnp3_confirmations::every_public_fragment_metadata_field_is_rechecked_for_both_participants`.
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(f: &mut ApplicationFragment) {
//!     f.final_fragment = !f.final_fragment();
//! }
//! ```
//!
//! `confirmation_requested` replaces `dnp3_confirmations::every_public_fragment_metadata_field_is_rechecked_for_both_participants`.
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(f: &mut ApplicationFragment) {
//!     f.confirmation_requested = !f.confirmation_requested();
//! }
//! ```
//!
//! `frames` replaces `dnp3_confirmations::every_public_fragment_metadata_field_is_rechecked_for_both_participants`, `dnp3_confirmations::reused_frame_indices_and_post_fin_duplicates_cannot_be_laundered`, `dnp3_workflow::complete_message_pairing_rejects_duplicate_frame_refs_and_post_fin_clones`.
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(f: &mut ApplicationFragment) {
//!     f.frames.push(0);
//! }
//! ```
//!
//! `raw` replaces `dnp3_confirmations::public_apdu_role_rewrite_cannot_hide_a_duplicate_confirm_from_verification`, `dnp3_confirmations::selected_application_header_source_spans_are_rechecked_not_just_bytes`, `dnp3_confirmations::all_truncated_link_and_application_prefixes_are_explicit_not_candidates`.
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(f: &mut ApplicationFragment) {
//!     f.raw = f.raw().slice(0..1).unwrap();
//! }
//! ```
//!
//! `objects` replaces `dnp3_confirmations::every_public_fragment_metadata_field_is_rechecked_for_both_participants`.
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(f: &mut ApplicationFragment) {
//!     f.objects = EvidenceBytes::default();
//! }
//! ```
//!
//! ## `LinkFrame`
//!
//! `stream_offset`:
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(l: &mut LinkFrame) {
//!     l.stream_offset += 1;
//! }
//! ```
//!
//! `control` replaces `dnp3_confirmations::forged_public_link_fields_crc_and_source_offsets_are_not_witnesses`.
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(l: &mut LinkFrame) {
//!     l.control ^= 0x20;
//! }
//! ```
//!
//! `link_control` replaces `dnp3_confirmations::forged_public_link_fields_crc_and_source_offsets_are_not_witnesses`.
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(l: &mut LinkFrame) {
//!     l.link_control.direction = !l.link_control().direction;
//! }
//! ```
//!
//! `source` replaces `dnp3_confirmations::forged_public_link_fields_crc_and_source_offsets_are_not_witnesses`.
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(l: &mut LinkFrame) {
//!     l.source ^= 1;
//! }
//! ```
//!
//! `destination` replaces `dnp3_confirmations::forged_public_link_fields_crc_and_source_offsets_are_not_witnesses`.
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(l: &mut LinkFrame) {
//!     l.destination ^= 1;
//! }
//! ```
//!
//! `broadcast` replaces `dnp3_confirmations::forged_public_link_fields_crc_and_source_offsets_are_not_witnesses`.
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(l: &mut LinkFrame) {
//!     l.broadcast = !l.broadcast();
//! }
//! ```
//!
//! `user_data` replaces `dnp3_confirmations::forged_public_link_fields_crc_and_source_offsets_are_not_witnesses`.
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(l: &mut LinkFrame) {
//!     l.user_data = EvidenceBytes::default();
//! }
//! ```
//!
//! `raw` replaces `dnp3_confirmations::forged_public_link_fields_crc_and_source_offsets_are_not_witnesses`, `dnp3_confirmations::all_truncated_link_and_application_prefixes_are_explicit_not_candidates`.
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(l: &mut LinkFrame) {
//!     l.raw = l.raw().slice(0..1).unwrap();
//! }
//! ```
//!
//! ## `ApplicationMessage`
//!
//! `source`:
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(m: &mut ApplicationMessage) {
//!     m.source ^= 1;
//! }
//! ```
//!
//! `destination`:
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(m: &mut ApplicationMessage) {
//!     m.destination ^= 1;
//! }
//! ```
//!
//! `function`:
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(m: &mut ApplicationMessage) {
//!     m.function = 1;
//! }
//! ```
//!
//! `first_sequence` replaces `dnp3_workflow::forged_metadata_or_link_direction_cannot_authorize_pairing (first half)`.
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(m: &mut ApplicationMessage) {
//!     m.first_sequence = 7;
//! }
//! ```
//!
//! `class`:
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(m: &mut ApplicationMessage) {
//!     m.class = MessageClass::Unknown;
//! }
//! ```
//!
//! `complete`:
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(m: &mut ApplicationMessage) {
//!     m.complete = !m.complete();
//! }
//! ```
//!
//! `fragments`:
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(m: &mut ApplicationMessage) {
//!     m.fragments.push(0);
//! }
//! ```
//!
//! `packets`:
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(m: &mut ApplicationMessage) {
//!     m.packets.clear();
//! }
//! ```
//!
//! `objects`:
//!
//! ```compile_fail,E0616
//! # #[allow(unused_imports)]
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, ApplicationMessage, Dnp3Result, LinkFrame, MessageClass};
//! # #[allow(unused_imports)]
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! fn forge(m: &mut ApplicationMessage) {
//!     m.objects = EvidenceBytes::default();
//! }
//! ```
//!
//! ## Construction
//!
//! A fragment cannot be assembled by hand either. This replaces
//! `semantic_subset::dnp_fragment_helper_rejects_forged_context`, which built a
//! fragment whose function disagreed with its header bytes.
//!
//! ```compile_fail,E0451
//! # use pcap_evidence_protocols::dnp3::{ApplicationFragment, MessageClass};
//! # use pcap_evidence_core::provenance::EvidenceBytes;
//! let fragment = ApplicationFragment {
//!     source: 1,
//!     destination: 2,
//!     control: 0xc0,
//!     function: 0x81,
//!     sequence: 0,
//!     class: MessageClass::Response,
//!     iin: None,
//!     first: true,
//!     final_fragment: true,
//!     confirmation_requested: false,
//!     frames: vec![],
//!     objects: EvidenceBytes::default(),
//!     raw: EvidenceBytes::default(),
//! };
//! ```
