#!/usr/bin/env python3
"""Intentional production-code defects must make their exact tests go red.
Works in owned temporary copies, never edits the user's working tree. Compilation
failure does NOT count as a killed semantic mutant. Requires installed pinned Rust.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MUTANTS = [
    (
        "crates/core/src/tcp/generation.rs",
        "            let goes_on = generation >= self.settled",
        "            let goes_on = true",
        "pcap-evidence-index",
        "tracker",
        "silence_ends_no_connection_that_is_open",
    ),
    (
        "crates/core/src/tcp/generation.rs",
        "            && near(direction, sequence)\n",
        "",
        "pcap-evidence-index",
        "tracker",
        "silence_ends_no_connection_that_is_open",
    ),
    (
        "crates/core/src/tcp/generation.rs",
        "            && ack.is_none_or(|ack| near(1 - direction, ack))\n",
        "",
        "pcap-evidence-index",
        "tracker",
        "silence_ends_no_connection_that_is_open",
    ),
    (
        "crates/core/src/tcp/generation.rs",
        "(self.frontier.iter().any(Option::is_some) || self.syn.iter().all(Option::is_some))",
        "true",
        "pcap-evidence-index",
        "tracker",
        "silence_ends_no_connection_that_is_open",
    ),
    (
        "crates/index/src/ledger.rs",
        "if pause == Pause::Long && ends && !self.endures(tuple) {",
        "if pause == Pause::Long && ends {",
        "pcap-evidence-index",
        "tracker",
        "silence_ends_no_connection_that_is_open",
    ),
    (
        "crates/index/src/ledger.rs",
        "        progress |= state.settled() != settled;\n",
        "",
        "pcap-evidence-index",
        "tracker",
        "a_new_connection_ends_the_silent_one_before_it_with_its_first_data",
    ),
    (
        "crates/index/src/ledger.rs",
        "        let mut progress = pause.is_some_and(|pause| pause != Pause::Short);",
        "        let mut progress = false;",
        "pcap-evidence-index",
        "tracker",
        "silence_ends_no_connection_that_is_open",
    ),
    (
        "crates/core/src/tcp/generation.rs",
        "            if latest.sides > others\n",
        "            if false\n",
        "pcap-evidence-index",
        "tracker",
        "the_numbers_of_a_packet_tell_which_connection_it_is_of",
    ),
    (
        "crates/core/src/tcp/generation.rs",
        "                || (latest.next && !latest.contradicted && latest.sides == others)\n",
        "",
        "pcap-evidence-index",
        "tracker",
        "the_numbers_of_a_packet_tell_which_connection_it_is_of",
    ),
    (
        "crates/core/src/tcp/generation.rs",
        "                || (others == 0 && !ends && near())\n",
        "",
        "pcap-evidence-index",
        "tracker",
        "the_numbers_of_a_packet_tell_which_connection_it_is_of",
    ),
    (
        "crates/core/src/tcp/generation.rs",
        "others == 0 && !ends && near()",
        "others == 0 && near()",
        "pcap-evidence-index",
        "tracker",
        "the_numbers_of_a_packet_tell_which_connection_it_is_of",
    ),
    (
        "crates/core/src/tcp/generation.rs",
        "c.syn() || c.rst() && c.ack() && state.opening()",
        "false",
        "pcap-evidence-index",
        "tracker",
        "the_numbers_of_a_packet_tell_which_connection_it_is_of",
    ),
    (
        "crates/core/src/tcp/generation.rs",
        "!refused(g))?;",
        "g < self.generations)?;",
        "pcap-evidence-index",
        "tracker",
        "the_numbers_of_a_packet_tell_which_connection_it_is_of",
    ),
    (
        "crates/core/src/tcp/generation.rs",
        "later.clone().all(copied)",
        "true",
        "pcap-evidence-index",
        "tracker",
        "the_numbers_of_a_packet_tell_which_connection_it_is_of",
    ),
    (
        "crates/core/src/tcp/generation.rs",
        ".map_or_else(sent_before, |isn|",
        ".map_or(false, |isn|",
        "pcap-evidence-index",
        "tracker",
        "the_numbers_of_a_packet_tell_which_connection_it_is_of",
    ),
    (
        "crates/core/src/tcp/generation.rs",
        "!state(g).settled() && (state(first.generation)",
        "(state(first.generation)",
        "pcap-evidence-index",
        "tracker",
        "the_numbers_of_a_packet_tell_which_connection_it_is_of",
    ),
    (
        "crates/core/src/tcp/generation.rs",
        "fits.has_all && state(g).only_answers()",
        "state(g).only_answers()",
        "pcap-evidence-index",
        "tracker",
        "the_numbers_of_a_packet_tell_which_connection_it_is_of",
    ),
    (
        "crates/core/src/tcp/generation.rs",
        "filter(|_| !self.moved_far(side))",
        "filter(|_| true)",
        "pcap-evidence-index",
        "long",
        "a_connection_that_moved_far_keeps_its_packets_beside_an_attempt",
    ),
    (
        "crates/core/src/tcp/generation.rs",
        "state.only_opens()",
        "state.first_payload_at.is_none()",
        "pcap-evidence-index",
        "tracker",
        "an_attempt_waits_for_its_answer_and_then_ends",
    ),
    (
        "crates/core/src/tcp/generation.rs",
        "is_ok_and(|far| far >= 0))\n",
        "is_ok())\n",
        "pcap-evidence-index",
        "tracker",
        "the_numbers_of_a_packet_tell_which_connection_it_is_of",
    ),
    (
        "crates/core/src/tcp/generation.rs",
        "!x.closed && !state(x.generation).opening()",
        "!x.closed",
        "pcap-evidence-index",
        "tracker",
        "the_numbers_of_a_packet_tell_which_connection_it_is_of",
    ),
    (
        "crates/core/src/tcp/generation.rs",
        "(within || !unseen).then_some(within)",
        "Some(within)",
        "pcap-evidence-index",
        "tracker",
        "the_numbers_of_a_packet_tell_which_connection_it_is_of",
    ),
    (
        "crates/core/src/tcp/generation.rs",
        "far(1 - direction, segment.acknowledgement).is_some_and(|far| far <= 0)",
        "false",
        "pcap-evidence-index",
        "tracker",
        "the_numbers_of_a_packet_tell_which_connection_it_is_of",
    ),
    (
        "crates/core/src/tcp/generation.rs",
        "fits.sides == 2 && fits.next &&",
        "fits.sides == 2 &&",
        "pcap-evidence-index",
        "tracker",
        "the_numbers_of_a_packet_tell_which_connection_it_is_of",
    ),
    (
        "crates/core/src/tcp/generation.rs",
        "(asks && at == sequence.wrapping_add(1))",
        "false",
        "pcap-evidence-index",
        "tracker",
        "the_numbers_of_a_packet_tell_which_connection_it_is_of",
    ),
    (
        "crates/core/src/tcp/generation.rs",
        "            || self.syn[direction]"
        ".is_some_and(|isn| segment.only_asks(isn.wrapping_add(1)))\n",
        "",
        "pcap-evidence-index",
        "tracker",
        "a_sign_of_life_before_the_first_byte_is_of_the_connection",
    ),
    (
        "crates/index/src/probe.rs",
        "        if segment.only_asks(*origin) {",
        "        if false {",
        "pcap-evidence-index",
        "tracker",
        "a_sign_of_life_before_the_first_byte_is_of_the_connection",
    ),
    (
        "crates/index/src/ledger.rs",
        "                    !now.active(state, self.rules.idle_ns) && (at < last",
        "                    (at < last",
        "pcap-evidence-index",
        "tracker",
        "the_numbers_of_a_packet_tell_which_connection_it_is_of",
    ),
    (
        "crates/index/src/ledger.rs",
        "None if self.silent.contains(&(tuple.last_frame, id)) => Pause::Untimed,",
        "None if false => Pause::Untimed,",
        "pcap-evidence-index",
        "tracker",
        "without_times_a_connection_goes_on_only_where_it_was",
    ),
    (
        "crates/core/src/tcp/generation.rs",
        "            && !self.ended_before(direction, sequence, ack)\n",
        "",
        "pcap-evidence-index",
        "tracker",
        "after_a_silence_nothing_follows_the_end_of_a_side",
    ),
    (
        "crates/index/src/ledger.rs",
        "let Some(&(_, id)) = self.silent.first() else {",
        "let Some(&(_, id)) = self.silent.last() else {",
        "pcap-evidence-index",
        "build",
        "a_full_ledger_gives_up_what_was_silent_longest",
    ),
    (
        "crates/index/src/ledger.rs",
        "        self.set_aside(before);\n",
        "        self.set_aside(None);\n",
        "pcap-evidence-index",
        "rotation",
        "a_new_file_makes_room_with_what_was_silent_before_it",
    ),
    (
        "crates/stream/src/runner.rs",
        "            && !a.tracker.as_ref().is_some_and(TcpTracker::endures);",
        ";",
        "pcap-evidence-stream",
        "truth::windows",
        "an_answer_can_come_after_a_long_pause",
    ),
    (
        "crates/stream/src/runner.rs",
        ".is_some_and(|(h, tracker)| tracker.goes_on(key.scope.clone(), &h));",
        ".is_some_and(|_| false);",
        "pcap-evidence-stream",
        "truth::windows",
        "an_answer_can_come_after_a_long_pause",
    ),
    (
        "crates/core/src/tcp/loss.rs",
        "            || self.goes_on(flow, max_span)\n",
        "",
        "pcap-evidence-stream",
        "semantic_pipeline::provisional_transport",
        "provisional_loss_uses_the_final_admitted_idle_interval",
    ),
    (
        "crates/bundle/src/rows/project.rs",
        "code.is_some() && !(asking && self.is_candidate())",
        "code.is_some()",
        "pcap-evidence-bundle",
        "truth::points",
        "what_became_of_a_modbus_request_is_true_wherever_the_recording_stops",
    ),
    (
        "crates/bundle/src/rows/project.rs",
        'Ok(if ended { "unanswered" } else { "open" })',
        'Ok(if ended || true { "unanswered" } else { "open" })',
        "pcap-evidence-bundle",
        "truth::points",
        "what_became_of_a_modbus_request_is_true_wherever_the_recording_stops",
    ),
    (
        "crates/export/src/later.rs",
        "if part.shown_to >= self.packets && end != Some(End::AfterLoss) {",
        "if part.shown_to >= self.packets {",
        "pcap-evidence-export",
        "later::tests",
        "the_end_of_a_connection_is_told_to_the_parts_whose_requests_waited_for_it",
    ),
    (
        "crates/core/src/pipeline.rs",
        "let begun = self.begun.contains(&segment.source);",
        "let begun = !self.begun.is_empty();",
        "pcap-evidence",
        "dnp3_confirmations",
        "an_old_handshake_does_not_set_the_place_of_its_sender",
    ),
    (
        "crates/core/src/pipeline.rs",
        "self.resumed && segment.syn()",
        "false && segment.syn()",
        "pcap-evidence",
        "engine::replay::tests",
        "a_copy_of_the_handshake_in_a_later_part_begins_no_connection",
    ),
    (
        "crates/snapshot/src/engine/replay.rs",
        "is_some_and(|f| f.cut)",
        "is_some_and(|_| false)",
        "pcap-evidence",
        "engine::replay::tests",
        "a_message_beside_a_cut_can_have_its_partner_there",
    ),
    (
        "crates/export/src/parts.rs",
        "            continuity.cut();\n",
        "",
        "pcap-evidence-export",
        "parts::tests",
        "nothing_after_a_cut_is_certain_and_what_waited_can_be_answered_there",
    ),
    (
        "crates/bundle/src/scope.rs",
        "told.is_some_and(|to| to > reached[asking])",
        "told.is_some_and(|to| reached[asking] == 0 || to > reached[asking])",
        "pcap-evidence-bundle",
        "truth",
        "an_answer_after_packets_without_data_is_reported_once",
    ),
    (
        "crates/protocols/src/continuity.rs",
        "segment.doubted = true;",
        "segment.doubted = false;",
        "pcap-evidence-bundle",
        "truth",
        "an_answer_that_nobody_can_read_may_be_the_one_to_a_request_that_waits",
    ),
    (
        "crates/protocols/src/continuity.rs",
        "sent.packet = sent.packet.min(carrier.packet);",
        "",
        "pcap-evidence-protocols",
        "continuity::tests",
        "a_request_counts_from_its_first_packet_in_the_capture",
    ),
    (
        "crates/protocols/src/continuity.rs",
        "let less = sent.acknowledged.is_none_or(|least| after(least, to));",
        "let less = sent.acknowledged.is_none_or(|least| after(to, least));",
        "pcap-evidence-protocols",
        "continuity::tests",
        "what_a_response_had_got_is_the_least_of_all_its_packets",
    ),
    (
        "crates/protocols/src/continuity.rs",
        "let last = self.next == self.fin;",
        "let last = self.fin.is_some();",
        "pcap-evidence-protocols",
        "continuity::tests",
        "a_response_can_come_after_its_client_ended",
    ),
    (
        "crates/protocols/src/continuity/wire.rs",
        "if head[0] & 0x40 != 0 {",
        "if head[0] & 0x40 != 0 && own.messages.is_empty() {",
        "pcap-evidence-protocols",
        "continuity::wire::tests",
        "a_dnp3_response_among_the_fragments_of_a_report_counts_from_its_own_end",
    ),
    (
        "crates/protocols/src/continuity/state.rs",
        "side.progress.complete.clear();",
        "",
        "pcap-evidence-protocols",
        "continuity::wire::tests",
        "a_dnp3_message_among_the_fragments_of_another_answers_what_was_asked_before_it",
    ),
    (
        "crates/core/src/tcp/generation.rs",
        "end: end.max().unwrap_or(0) + i64::from(fin),",
        "end: end.max().unwrap_or(0) + i64::from(fin || stream.anchored),",
        "pcap-evidence",
        "dnp3_confirmations",
        "an_answer_can_be_to_a_request_without_its_last_byte",
    ),
    (
        "crates/protocols/src/iec104/pairing.rs",
        "objects(|cause| cause != 6, sent)",
        "objects(|cause| cause != 6 && !answers(cause), sent)",
        "pcap-evidence-stream",
        "truth::cases",
        "a_refusal_is_of_the_request_before_it",
    ),
    (
        "crates/index/src/build.rs",
        "if last - time <= OUT_OF_ORDER {",
        "if last <= time {",
        "pcap-evidence-index",
        "rotation",
        "a_connection_goes_on_if_the_clock_does",
    ),
    (
        "crates/index/src/ledger.rs",
        "let all = self.times.iter().min().copied();",
        "let all = self.times.back().copied();",
        "pcap-evidence-index",
        "build",
        "the_time_of_others_does_not_cut_a_connection",
    ),
    (
        "crates/protocols/src/transaction.rs",
        "let start = if start_known { 0 } else { i64::MIN };",
        "let start = if start_known { i64::MIN } else { i64::MIN };",
        "pcap-evidence-export",
        "parts",
        "an_answer_from_before_a_part_is_not_lost_in_it",
    ),
    (
        "crates/protocols/src/transaction.rs",
        "            Some(at) => at,\n",
        "            Some(_) => closed.len(),\n",
        "pcap-evidence-protocols",
        "transactions",
        "a_response_that_does_not_say_what_its_sender_had_is_no_sure_one",
    ),
    (
        "crates/export/src/later.rs",
        "partition_point(sent)",
        "partition_point(|_| true)",
        "pcap-evidence-bundle",
        "truth",
        "an_answer_belongs_to_no_request_that_was_sent_after_it",
    ),
    (
        "crates/core/src/time.rs",
        "value & 0x80 == 0",
        "value & 0x70 == 0",
        "pcap-evidence",
        "capture_contract",
        "section_endianness_interface_reset_and_signed_offset",
    ),
    (
        "crates/core/src/tcp/assembler.rs",
        "if policy == OverlapPolicy::RejectConflict {",
        "if false && policy == OverlapPolicy::RejectConflict {",
        "pcap-evidence",
        "reconstruction",
        "conflicting_overlap_is_an_explicit_gap_not_fabricated_payload",
    ),
    (
        "crates/snapshot/src/index.rs",
        "if index.encode()?.as_slice() != sidecar {",
        "if false && index.encode()?.as_slice() != sidecar {",
        "pcap-evidence",
        "integrity",
        "sidecar_self_hash_cannot_authorize_forged_metadata",
    ),
    (
        "crates/index/src/ledger.rs",
        "TcpPolicy::Tracker => SequenceWindow::Anchor,",
        "TcpPolicy::Tracker => SequenceWindow::Frontier,",
        "pcap-evidence-index",
        "tracker",
        "fixed_span_and_rolling_frontier_are_distinct_profiles",
    ),
    (
        "crates/index/src/ledger.rs",
        "TcpPolicy::Frontier => SequenceWindow::Frontier,",
        "TcpPolicy::Frontier => SequenceWindow::Anchor,",
        "pcap-evidence-index",
        "long",
        "a_connection_moving_more_than_the_default_stream_span_is_one_session",
    ),
    (
        "crates/core/src/tcp/generation.rs",
        "Some(u64::from(seq.wrapping_sub(start)) <= reach)",
        "Some(start == start && sequence_delta(seq, f.sequence)"
        ".is_ok_and(|d| d.abs() <= max_span))",
        "pcap-evidence-index",
        "long",
        "a_delayed_retransmission_after_reuse_is_never_the_later_sessions",
    ),
    (
        "crates/index/src/build.rs",
        'expect("outputs", Json::array(outputs))?;',
        "let _ = outputs;",
        "pcap-evidence-index",
        "reuse",
        "a_file_from_another_run_refuses_reuse",
    ),
    (
        "crates/index/src/range.rs",
        'blocks.push((section, "section_block_sha256"));',
        "let _ = section;",
        "pcap-evidence-index",
        "range",
        "a_section_header_change_refuses_that_sections_records_only",
    ),
    (
        "crates/index/src/range.rs",
        "if index.checked_add(1) != Some(e.frame) {",
        "if false && index.checked_add(1) != Some(e.frame) {",
        "pcap-evidence-index",
        "range",
        "a_sealed_index_whose_entries_contradict_it_is_refused_by_name",
    ),
    (
        "crates/index/src/range.rs",
        "Ok(0) => return Err(short(field, offset)),",
        "Ok(0) => return Err(mismatch(field, offset)),",
        "pcap-evidence-index",
        "range",
        "an_unreadable_short_or_changed_source_are_three_outcomes",
    ),
    (
        "crates/index/src/range.rs",
        "Some(section) if section.section == block.section => {}",
        "Some(_) => {}",
        "pcap-evidence-index",
        "range",
        "a_sealed_index_naming_another_sections_interface_is_refused",
    ),
    (
        "crates/index/src/range.rs",
        "if self.entry(ordinal)? != *entry {",
        "if false {",
        "pcap-evidence-index",
        "range",
        "verification_binds_the_supplied_record_to_its_indexed_frame",
    ),
    (
        "crates/index/src/chain/declaration.rs",
        ".map(|index| self.mappings[index].logical)",
        ".map(|_| interface.1)",
        "pcap-evidence-index",
        "chain_scope",
        "remapped_interface_continues_and_reused_ordinal_stays_separate",
    ),
    (
        "crates/index/src/chain.rs",
        "self.chain\n            .restore(self.prepared.entry, self.prepared.predecessor, true)?;"
        "\n        self.view.commit",
        "self.view.commit",
        "pcap-evidence-index",
        "chain",
        "prepared_artifacts_are_rechecked_at_commit",
    ),
    (
        "crates/index/src/chain/checkpoint.rs",
        'if b.raw("predecessor")? !=',
        'if false && b.raw("predecessor")? !=',
        "pcap-evidence-index",
        "chain::checkpoint::tests",
        "a_valid_seal_does_not_override_the_callers_checkpoint_context",
    ),
    (
        "crates/protocols/src/modbus/framing.rs",
        "(at == 0 || self.fits(&self.bytes[at + UNIT_END..end])) && self.leads_on(end)",
        "(at == 0 || self.fits(&self.bytes[at + UNIT_END..end])) | self.leads_on(end)",
        "pcap-evidence-protocols",
        "modbus_framing",
        "every_message_after_a_loss_is_found_and_none_is_invented",
    ),
    (
        "crates/stream/src/plugin/builtin.rs",
        "let unread = unread.contains(&flow_key(context));",
        "let unread = false;",
        "pcap-evidence-stream",
        "semantic_pipeline",
        "both_engines_read_modbus_chunks_that_do_not_start_at_a_message",
    ),
    (
        "crates/bundle/src/observed.rs",
        "cuts.range(start + 1..at).next().copied().unwrap_or(at)",
        "at",
        "pcap-evidence-bundle",
        "scope",
        "unframed_bytes_that_share_a_packet_with_a_message_are_reported_apart",
    ),
    (
        "crates/protocols/src/transaction.rs",
        "if waits && !Counts::differ(&asked, &answered, wanted - open.0) {",
        "if false {",
        "pcap-evidence-stream",
        "parity::lossy",
        "after_a_loss_a_client_that_does_not_wait_for_each_response_leaves_possible_pairs",
    ),
    (
        "crates/protocols/src/transaction.rs",
        "if late && before.iter().any(",
        "if false && before.iter().any(",
        "pcap-evidence-stream",
        "parity::lossy",
        "a_contradiction_leaves_nothing_paired_by_order_if_the_start_was_not_captured",
    ),
    (
        "crates/protocols/src/transaction.rs",
        ".filter(|(a, b)| a.nothing_missing_until(b))",
        "",
        "pcap-evidence-stream",
        "parity::lossy",
        "a_request_without_a_response_leaves_possible_pairs_across_losses",
    ),
    (
        "crates/protocols/src/transaction.rs",
        "[Partners::Possible, Partners::Known]",
        "[Partners::Known, Partners::Known]",
        "pcap-evidence-protocols",
        "transactions",
        "a_message_without_a_partner_leaves_possible_pairs",
    ),
    (
        "crates/protocols/src/transaction.rs",
        "Exchange::of(&[request, response], Partners::Possible)",
        "Exchange::of(&[request, response], Partners::Known)",
        "pcap-evidence-bundle",
        "truth",
        "a_certain_pair_is_a_true_one_however_the_connection_is_divided",
    ),
    (
        "crates/protocols/src/transaction.rs",
        ".any(|m| !m.boundary_verified || m.after_loss() || m.silent)",
        ".any(|m| !m.boundary_verified || m.silent)",
        "pcap-evidence-protocols",
        "transactions",
        "r4_dnp3_on_a_lossy_flow_pairs_and_does_not_claim_absence",
    ),
    (
        "crates/index/src/chain.rs",
        "declaration: self.prefixes[(n - 1) as usize],",
        "declaration: self.header,",
        "pcap-evidence-index",
        "chain_scope",
        "earlier_entry_and_header_are_bound_but_a_new_epoch_starts_empty",
    ),
    (
        "crates/index/src/chain/cursor.rs",
        "if self.pending().is_some_and(|p| p.switch_pending) {",
        "if false {",
        "pcap-evidence-index",
        "chain::cursor::tests",
        "repair_uses_fixed_target_under_sustained_ingest_then_switches_once",
    ),
    (
        "crates/export/src/retrieval.rs",
        "if sha256::digest(data) != block.digest {",
        'if block.field != "record_sha256" && sha256::digest(data) != block.digest {',
        "pcap-evidence-export",
        "retrieval::tests",
        "record_header_payload_and_total_length_contradictions_quarantine_the_version",
    ),
    (
        "crates/export/src/source.rs",
        "if response.range != range {",
        "if false {",
        "pcap-evidence-export",
        "retrieval::tests",
        "transport_failures_do_not_quarantine_or_prevent_a_healthy_retry",
    ),
    (
        "crates/core/src/pipeline.rs",
        "let scope = Scope {\n            section,\n            interface,",
        "let scope = Scope {\n            section: meta.section,"
        "\n            interface: meta.interface,",
        "pcap-evidence-export",
        "chain",
        "the_split_field_points_back_to_both_original_records_and_their_exact_bytes",
    ),
    (
        "crates/export/src/replay/input.rs",
        "f.replay.epoch = cuts.get(&f.scope).copied().unwrap_or_default();",
        "f.replay.epoch = 0;",
        "pcap-evidence-export",
        "chain",
        "linked_packets_survive_a_gap_or_cut_but_reconstruction_stops_at_the_link",
    ),
    (
        "crates/export/src/replay/input.rs",
        'interface: number(row, "logical_interface")?,',
        "interface: 0,",
        "pcap-evidence-export",
        "chain",
        "selecting_both_sessions_does_not_stitch_the_same_tuple_across_distinct_taps",
    ),
    (
        "crates/export/src/source.rs",
        ".map_err(|e| failed(at, e))?;",
        ".map_err(|e| {let _=store.quarantine(location,&e);failed(at, e)})?;",
        "pcap-evidence-export",
        "retrieval::tests",
        "transport_failures_do_not_quarantine_or_prevent_a_healthy_retry",
    ),
    (
        "crates/search/src/catalog.rs",
        "for result in results {\n            result?",
        "for result in results {\n            let _=result;",
        "pcap-evidence-search",
        "catalog::tests",
        "partial_bulk_and_refresh_delay_never_publish_receipts",
    ),
    (
        "crates/search/src/manifest.rs",
        "self.digest != content(docs, limits)?",
        "false",
        "pcap-evidence-search",
        "catalog::tests",
        "compacted_values_are_checked_before_publication",
    ),
    (
        "crates/search/src/catalog/visibility.rs",
        "if !represented.contains(&entry.receipt) {",
        "if false {",
        "pcap-evidence-search",
        "catalog::tests",
        "offline_cleanup_keeps_commits_ahead_of_the_marker_and_rebuilds_missing_staging",
    ),
    (
        "crates/search/src/catalog/reader.rs",
        "if a.manifest != pin.manifest {",
        "if false {",
        "pcap-evidence-search",
        "rotation",
        "three_rotations_survive_compaction_restart_and_migration",
    ),
    (
        "crates/bundle/src/fields.rs",
        "inputs.push(id);",
        "let _=id;",
        "pcap-evidence-bundle",
        "capture",
        "request_writes_have_their_own_address_while_response_words_depend_on_the_pair",
    ),
    (
        "crates/bundle/src/build.rs",
        "if packet.truncated == 0 {",
        "if true {",
        "pcap-evidence-bundle",
        "capture",
        "a_snapped_tail_is_neither_a_decoded_response_nor_a_missing_tcp_interval",
    ),
    (
        "crates/bundle/src/verify.rs",
        "if reader.selected.finalize() != span.bytes_sha256 {",
        "if false {",
        "pcap-evidence-bundle",
        "verify::tests",
        "selected_hash_is_checked_even_when_record_matches",
    ),
    (
        "crates/bundle/src/source.rs",
        "frame,\n                member,",
        "frame:meta.frame,\n                member,",
        "pcap-evidence-bundle",
        "replay",
        "rotated_field_witnesses_are_original_records_and_bases_are_independent",
    ),
    (
        "crates/bundle/src/overlay.rs",
        "left != base || right != limit",
        "left != base && right != limit",
        "pcap-evidence-bundle",
        "application",
        "partially_observed_scalars_on_both_edges_leave_the_inner_field_intact",
    ),
    (
        "crates/bundle/src/overlay.rs",
        "paired.and_then(|g| g.instant(book))",
        "group.instant(book)",
        "pcap-evidence-bundle",
        "application",
        "split_adus_use_first_contributing_frames_even_when_the_value_arrives_after_expiry",
    ),
    (
        "crates/bundle/src/overlay.rs",
        "self.group.function == 4",
        "self.group.function == 3",
        "pcap-evidence-bundle",
        "application",
        "holding_and_input_reads_at_the_same_address_select_distinct_fields",
    ),
    (
        "crates/bundle/src/model.rs",
        "start <= t && t < end",
        "start <= t && t <= end",
        "pcap-evidence-bundle",
        "application",
        "exact_response_boundary_distinguishes_a_gap_from_an_adjacent_version",
    ),
    (
        "crates/export/src/replay/input.rs",
        'interface: number(row, "logical_interface")?,',
        "interface: 0,",
        "pcap-evidence-export",
        "rotated",
        "two_logical_taps_in_one_export_cannot_complete_the_split_request",
    ),
    (
        "crates/index/src/ledger.rs",
        "TcpPolicy::Frontier => SequenceWindow::Frontier,",
        "TcpPolicy::Frontier => SequenceWindow::Anchor,",
        "pcap-evidence-export",
        "rotated",
        "long_session_advances_beyond_both_anchors_and_replays_every_field",
    ),
    (
        "crates/snapshot/src/correlate.rs",
        "flow: application.flow,\n            // A protocol label",
        "flow: 0,\n            // A protocol label",
        "pcap-evidence-export",
        "rotated",
        "contiguous_bytes_decode_without_a_break_but_neither_reconstruct_nor_pair_across_a_link",
    ),
    (
        "crates/search/src/document.rs",
        ".is_none_or(|scope| *scope == s.key.scope)",
        ".is_none_or(|_| true)",
        "pcap-evidence-search",
        "filters",
        "each_filter_excludes_exactly_one_decoy_on_both_rotations",
    ),
    (
        "crates/bundle/src/source.rs",
        "object: Some(idx.object().clone()),",
        "object: None,",
        "pcap-evidence-bundle",
        "rotated",
        "fc23_crosses_objects_and_uses_the_paired_request_to_address_response_words",
    ),
]


# A reconstruction cut isolates flows, the midstream start independently splits
# pairs, and the acknowledgment number of the response does too. To simulate
# cross-cut pairing, remove all three guards while leaving the byte reconstruction
# epochs intact.
COMPANIONS = {
    "contiguous_bytes_decode_without_a_break_but_neither_reconstruct_nor_pair_across_a_link": [
        (
            "crates/snapshot/src/engine/replay.rs",
            "if completed(request) != completed(response) {",
            "if false {",
        ),
        (
            "crates/protocols/src/transaction.rs",
            "let earlier = response.precedes(request)",
            "let earlier = false && response.precedes(request)",
        ),
    ],
}


def run(root: Path, package: str, suite: str, test: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [
            "cargo",
            "test",
            "-p",
            package,
            "--locked",
            "--offline",
            *(["--lib"] if suite.endswith("::tests") else ["--test", "it"]),
            f"{suite}::{test}",
            "--",
            "--exact",
        ],
        cwd=root,
        env=dict(
            os.environ,
            CARGO_TERM_COLOR="never",
            CARGO_TARGET_DIR=str(root.parent / "mutation-target"),
        ),
        capture_output=True,
        text=True,
        timeout=180,
    )


def main() -> int:
    if shutil.which("cargo") is None or shutil.which("rustc") is None:
        print(
            json.dumps(
                {
                    "status": "BLOCKED",
                    "reason": "native compiler unavailable",
                    "mutations_executed": 0,
                }
            )
        )
        return 2
    receipts = []
    with tempfile.TemporaryDirectory(prefix="pcap-evidence-mutation-") as directory:
        root = Path(directory) / "repo"
        shutil.copytree(
            ROOT,
            root,
            ignore=shutil.ignore_patterns(
                ".git",
                "target",
                ".local-tooling",
                ".local-build",
                "__pycache__",
                "out",
                "golden",
                "docs",
                "*.zip",
            ),
        )
        # Search compiles its template and tests its indexed field coverage
        # against the three session schemas. The engines agree except for what the
        # streaming contract lists. Keep those inputs with the code.
        for file in [
            "streaming/CONTRACT.md",
            "search/session-template.v1.json",
            *(
                f"schemas/session-{kind}.v1.schema.json"
                for kind in ("record", "segment", "closure")
            ),
        ]:
            dest = root / "docs" / file
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / "docs" / file, dest)
        for file, old, new, package, suite, test in MUTANTS:
            baseline = run(root, package, suite, test)
            assert baseline.returncode == 0 and "1 passed" in baseline.stdout, (
                baseline.stdout + baseline.stderr
            )
            originals = {}
            try:
                for name, anchor, replacement in [(file, old, new), *COMPANIONS.get(test, [])]:
                    path = root / name
                    original = path.read_text()
                    assert original.count(anchor) == 1, (name, "mutation anchor must be unique")
                    originals[path] = original
                    path.write_text(original.replace(anchor, replacement))
                mutant = run(root, package, suite, test)
                killed = (
                    mutant.returncode != 0
                    and f"test {suite}::{test} ... FAILED" in mutant.stdout
                    and "1 failed" in mutant.stdout
                )
                assert killed, (
                    "mutant survived, did not reach target test, or did not compile:\n"
                    + mutant.stdout
                    + mutant.stderr
                )
                receipts.append(
                    {
                        "file": file,
                        "mutated_files": [str(p.relative_to(root)) for p in originals],
                        "test": f"{suite}::{test}",
                        "status": "SEMANTIC_MUTANT_KILLED",
                        "stdout": mutant.stdout,
                    }
                )
            finally:
                for path, original in originals.items():
                    path.write_text(original)
    print(
        json.dumps(
            {"status": "PASS", "mutations_executed": len(receipts), "receipts": receipts}, indent=2
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
