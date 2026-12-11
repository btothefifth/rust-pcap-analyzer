use super::{
    input::{Input, Position},
    *,
};
use pcap_evidence::engine::Analysis;
use std::collections::BTreeSet;

fn index(value: &J) -> Result<usize> {
    if let J::String(s) = value {
        if let Ok(n) = s.parse() {
            return Ok(n);
        }
    }
    Err(bad("replay_reference"))
}

type Fields = Vec<(&'static str, J)>;
type Dependencies = BTreeSet<usize>;
type Cuts<'a> = BTreeMap<Digest, BTreeMap<Position, Vec<&'a str>>>;

struct Translator<'a> {
    input: &'a Input,
    messages: Vec<Vec<Vec<pcap_evidence_core::provenance::PacketId>>>,
    cuts: Cuts<'a>,
    extra: usize,
}

impl Translator<'_> {
    // Check expansion before cloning repeated object keys or candidate lists.
    fn origin(&mut self, packet: usize) -> Result<J> {
        let row = &self
            .input
            .frames
            .get(packet)
            .ok_or_else(|| bad("replay_packet"))?
            .origin;
        self.extra -= row.encoded_len_bounded(self.extra)?;
        Ok(row.clone())
    }

    fn annotate(&mut self, fields: &mut Fields, deps: &Dependencies) -> Result<()> {
        if !deps.is_empty() {
            let mut origins = Vec::new();
            for &p in deps {
                origins.push(self.origin(p)?);
            }
            fields.push(("conditional_on", J::Array(origins)));
        }
        Ok(())
    }

    fn pair(&mut self, fields: &mut Fields, deps: &mut Dependencies) -> Result<()> {
        let mut reasons = BTreeSet::new();
        for (key, refs) in fields.iter() {
            if !matches!(*key, "requests" | "responses" | "unclassified_messages") {
                continue;
            }
            let J::Array(refs) = refs else {
                return Err(bad("replay_references"));
            };
            for r in refs {
                let a = index(property(r, "application")?)?;
                let m = index(property(r, "message")?)?;
                let ids = self
                    .messages
                    .get(a)
                    .and_then(|msgs| msgs.get(m))
                    .ok_or_else(|| bad("replay_message"))?;
                for id in ids {
                    let p = id.frame as usize - 1;
                    let f = &self.input.frames[p];
                    if f.candidate {
                        deps.insert(p);
                    }
                    if let Some(cuts) = self.cuts.get(&f.scope) {
                        let nearest = if *key == "requests" {
                            cuts.range((
                                std::ops::Bound::Excluded(f.at),
                                std::ops::Bound::Unbounded,
                            ))
                            .next()
                        } else {
                            cuts.range(..=f.at).next_back()
                        };
                        if let Some((_, why)) = nearest {
                            reasons.extend(why.iter().copied());
                        }
                    }
                }
            }
        }
        let unpaired = fields.iter().any(|(k, v)| {
            matches!(*k, "requests" | "responses") && matches!(v,J::Array(rows) if rows.is_empty())
        });
        if unpaired && !reasons.is_empty() {
            fields.push(("unpaired_at", J::array(reasons.into_iter().map(J::from))));
        }
        for (k, v) in fields.iter_mut() {
            if *k == "read_mapping" {
                if let J::Object(map) = v {
                    self.annotate(map, deps)?;
                }
            }
        }
        Ok(())
    }

    fn visit(&mut self, value: &mut J, parent: &str) -> Result<Dependencies> {
        let mut deps = Dependencies::new();
        match value {
            J::Array(items) => {
                for item in items {
                    deps.extend(self.visit(item, parent)?);
                }
            }
            J::Object(fields) => {
                if fields.iter().any(|(k, _)| *k == "record_offset")
                    && fields.iter().any(|(k, _)| *k == "frame")
                {
                    let frame = index(
                        fields
                            .iter()
                            .find(|(k, _)| *k == "frame")
                            .map(|(_, v)| v)
                            .ok_or_else(|| bad("replay_frame"))?,
                    )?;
                    let p = frame.checked_sub(1).ok_or_else(|| bad("replay_frame"))?;
                    let J::Object(origin) = self.origin(p)? else {
                        return Err(bad("replay_origin"));
                    };
                    fields.retain(|(k, _)| !matches!(*k, "frame" | "record_offset"));
                    fields.extend(origin);
                    if self.input.frames[p].candidate {
                        deps.insert(p);
                    }
                    return Ok(deps);
                }
                for (key, v) in fields.iter_mut() {
                    // Extended references are a replay projection and do not
                    // claim the original, closed snapshot schemas.
                    if *key == "schema" {
                        *key = "projected_from";
                    }
                    deps.extend(self.visit(v, key)?);
                }
                if parent == "transaction_candidates" {
                    self.pair(fields, &mut deps)?;
                }
                if matches!(
                    parent,
                    "fields"
                        | "messages"
                        | "transaction_candidates"
                        | "dnp3_confirmation_candidates"
                        | "frames"
                        | "packets"
                ) {
                    self.annotate(fields, &deps)?;
                }
            }
            _ => {}
        }
        Ok(deps)
    }
}

pub(super) fn project(
    input: &Input,
    analysis: &Analysis,
    tree: &mut J,
    limits: &Limits,
) -> Result<()> {
    let mut cuts = Cuts::new();
    for b in &input.boundaries {
        if crate::manifest::kind(&b.reason) != "informational" {
            cuts.entry(b.scope)
                .or_default()
                .entry(b.at)
                .or_default()
                .push(&b.reason);
        }
    }
    let messages = analysis
        .applications()
        .iter()
        .map(|a| a.data.message_packets())
        .collect();
    let mut translator = Translator {
        input,
        messages,
        cuts,
        extra: limits.max_document_bytes,
    };
    translator.visit(tree, "analysis")?;
    Ok(())
}
