//! Checks compare typed assertions with fields from one selected bundle.
//! Source reads and producer replay are independent and use only server
//! inputs. Nothing in a request supplies a filename, producer or model.
use super::*;
use pcap_evidence_index::{range::RangeIndex, receipt::Receipt};
use reference::{Basis, Budget, Checks, Outcome, Reproduction};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::PathBuf;
#[cfg(test)]
mod tests;

fn parse(request: &str) -> Result<Receipt<'_>> {
    if request.len() > MAX_REQUEST {
        return Err(Error::limit("request_bytes"));
    }
    let r = Receipt::declaration(request, 65_536)?;
    if r.keys("")?
        .iter()
        .any(|k| !matches!(*k, "bundle_sha256" | "references" | "bases" | "claims"))
    {
        return Err(bad("request_key"));
    }
    Ok(r)
}

fn digest(r: &Receipt<'_>, key: &str) -> Result<Digest> {
    hex::decode_array(&r.string(key)?).ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidIndex,
            0,
            "malformed_reference",
            "digest_encoding",
        )
    })
}

/// The CLI uses the declared digest to select one of the capture's bundles.
pub fn requested_bundle(request: &str) -> Result<Digest> {
    digest(&parse(request)?, "bundle_sha256")
}

fn array(r: &Receipt<'_>, key: &str) -> Result<std::ops::Range<usize>> {
    let n = if r.keys("")?.contains(&key) {
        r.array_len(key)?
    } else {
        0
    };
    Ok(0..n)
}

struct Claim {
    id: Digest,
    agrees: Outcome,
}

fn claim(bundle: &Bundle, r: &Receipt<'_>, i: usize) -> Result<Claim> {
    let path = format!("claims.{i}");
    if r.keys(&path)?.len() != 3 {
        return Err(bad("claim"));
    }
    let id = digest(r, &format!("{path}.reference"))?;
    let field = bundle
        .fields
        .iter()
        .find(|f| f.reference == id)
        .ok_or_else(|| bad("claim_field"))?;
    if !matches!(bundle.references.get(&id),Some(Reference::Derived(d)) if d.kind==Kind::Field) {
        return Err(bad("claim_field"));
    }
    let key = format!("{path}.asserted_value");
    let raw = r.raw(&key)?;
    let equal = match raw {
        "false" | "true" => field.value == J::Bool(raw == "true"),
        _ if raw.starts_with('"') => field.value == J::String(r.string(&key)?),
        _ => {
            let integer = raw.parse::<i128>().map_err(|_| bad("asserted_value"))?;
            matches!(field.value, J::Number(value) if i128::from(value) == integer)
        }
    };
    let status = r.string(&format!("{path}.asserted_status"))?;
    let agrees = if !equal {
        Outcome::Contradicted("asserted_value")
    } else if status != "observed" {
        Outcome::Contradicted("asserted_status")
    } else {
        Outcome::Verified
    };
    Ok(Claim { id, agrees })
}

/// Hash the selected bytes during the full record read. Both digests then
/// describe the same read, even if the file changes under the checker.
struct Reader<'a> {
    file: File,
    budget: &'a mut Budget,
    position: u64,
    start: u64,
    end: u64,
    selected: sha256::Sha256,
    exhausted: bool,
}

impl Seek for Reader<'_> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.position = self.file.seek(to)?;
        Ok(self.position)
    }
}

impl Read for Reader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.budget.source_bytes(out.len() as u64).is_err() {
            self.exhausted = true;
            return Err(io::Error::other("source_bytes_read"));
        }
        let n = self.file.read(out)?;
        let a = self.start.saturating_sub(self.position).min(n as u64);
        let b = self.end.saturating_sub(self.position).min(n as u64);
        self.selected.update(&out[a as usize..b as usize]);
        self.position += n as u64;
        Ok(n)
    }
}

impl Reader<'_> {
    fn block(
        &mut self,
        (at, length, digest): (u64, u32, Digest),
        field: &'static str,
    ) -> Result<()> {
        let read = |e: io::Error| Error::new(ErrorCode::Io, at, field, e.to_string());
        self.seek(SeekFrom::Start(at)).map_err(read)?;
        let mut left = length as usize;
        let mut buffer = [0u8; 8192];
        let mut hasher = sha256::Sha256::new();
        while left != 0 {
            let want = left.min(buffer.len());
            let n = self.read(&mut buffer[..want]).map_err(read)?;
            if n == 0 {
                return Err(Error::new(ErrorCode::Truncated, at, field, "short source"));
            }
            hasher.update(&buffer[..n]);
            left -= n;
        }
        if hasher.finalize() != digest {
            return Err(Error::new(
                ErrorCode::SourceMismatch,
                at,
                field,
                "changed block",
            ));
        }
        Ok(())
    }

    fn local(&mut self, bundle: &Bundle, span: &Span) -> Result<()> {
        match bundle.metadata.get(&span.frame).map(Vec::as_slice) {
            Some([header]) => self.block(*header, "interpreting_block_sha256")?,
            Some([section, interface]) => {
                self.block(*section, "section_block_sha256")?;
                self.block(*interface, "interpreting_block_sha256")?;
            }
            _ => return Err(bad("range_index")),
        }
        self.block(
            (span.record_offset, span.record_length, span.record_sha256),
            "record_sha256",
        )
    }
}

struct Verifier<'a, F> {
    bundle: &'a Bundle,
    sources: &'a BTreeMap<u32, PathBuf>,
    index: Option<(u32, RangeIndex)>,
    details: BTreeMap<(Digest, &'static str), Option<(Digest, &'static str)>>,
    rerun: Option<F>,
    producer_bytes: u64,
    profiles: BTreeSet<Digest>,
    fresh: BTreeMap<Digest, Digest>,
    replay_failed: bool,
}

impl<F> Verifier<'_, F> {
    fn indexed(&mut self, reader: &mut Reader<'_>, span: &Span) -> Result<bool> {
        if self.index.as_ref().map(|(m, _)| *m) != Some(span.member) {
            let path = self
                .bundle
                .ranges
                .get(&span.member)
                .ok_or_else(|| bad("range_index"))?;
            let index = RangeIndex::open(path, 65_536).map_err(|_| bad("range_index"))?;
            self.index = Some((span.member, index));
        }
        let (_, idx) = self.index.as_mut().ok_or_else(|| bad("range_index"))?;
        if Some(idx.object()) != span.object.as_ref() {
            return Ok(false);
        }
        let entry = idx
            .frame(span.frame)
            .ok()
            .flatten()
            .ok_or_else(|| bad("range_index"))?;
        if idx.source_sha256() != span.source_sha256
            || entry.record_offset != span.record_offset
            || entry.record_length != span.record_length
            || entry.record_sha256 != span.record_sha256
            || entry.data_offset != span.data_offset
        {
            return Err(bad("range_index"));
        }
        idx.verify_record(reader, &entry).map(|()| true)
    }

    // Retain the exact field from record verification for a failed input,
    // including through a shared derived reference. The graph is validated
    // and depth-bounded before any result rows are rendered.
    fn detail(&mut self, id: Digest, reason: &'static str) -> Option<(Digest, &'static str)> {
        if let Some(value) = self.details.get(&(id, reason)) {
            return *value;
        }
        let refs = &self.bundle.references;
        let found = match &refs[&id] {
            Reference::Span(_) => None,
            Reference::Derived(d) => d
                .inputs
                .iter()
                .find_map(|&child| self.detail(child, reason)),
        };
        self.details.insert((id, reason), found);
        found
    }
}

fn recipe(d: &Derived) -> Result<Digest> {
    let mut binding = d.clone();
    binding.output_sha256 = [0; 32];
    Reference::Derived(binding).digest()
}

impl<F: FnOnce() -> Result<Vec<Bundle>>> Checks for Verifier<'_, F> {
    fn source(&mut self, span: &Span, budget: &mut Budget) -> Result<Outcome> {
        let id = Reference::Span(span.clone()).digest()?;
        let file = match self.sources.get(&span.member).map(File::open) {
            Some(Ok(file)) => file,
            Some(Err(e)) if e.kind() == io::ErrorKind::NotFound && span.object.is_some() => {
                self.details
                    .insert((id, "object_version"), Some((id, "object_version")));
                return Ok(Outcome::Unavailable("object_version"));
            }
            None if span.object.is_some() => {
                self.details
                    .insert((id, "object_version"), Some((id, "object_version")));
                return Ok(Outcome::Unavailable("object_version"));
            }
            _ => return Ok(Outcome::Unavailable("source_read")),
        };
        let start =
            span.record_offset + u64::from(span.data_offset) + u64::from(span.packet_offset);
        let mut reader = Reader {
            file,
            budget,
            position: 0,
            start,
            end: start + u64::from(span.length),
            selected: sha256::Sha256::new(),
            exhausted: false,
        };
        let verified = if span.object.is_some() {
            self.indexed(&mut reader, span)
        } else {
            reader.local(self.bundle, span).map(|()| true)
        };
        if reader.exhausted {
            return Err(Error::limit("source_bytes_read"));
        }
        if matches!(verified, Ok(false)) {
            self.details
                .insert((id, "object_version"), Some((id, "object_version")));
            return Ok(Outcome::Unavailable("object_version"));
        }
        if let Err(e) = verified {
            let result = match e.code {
                ErrorCode::SourceMismatch => Outcome::Contradicted(e.field),
                ErrorCode::Truncated => Outcome::Contradicted("source_truncated"),
                ErrorCode::Io => Outcome::Unavailable("source_read"),
                _ => Outcome::Unavailable("range_index"),
            };
            if let Some(reason) = result.reason() {
                self.details.insert((id, reason), Some((id, e.field)));
            }
            return Ok(result);
        }
        if reader.selected.finalize() != span.bytes_sha256 {
            return Ok(Outcome::Contradicted("bytes_sha256"));
        }
        Ok(Outcome::Verified)
    }

    fn reproduce(&mut self, d: &Derived, budget: &mut Budget) -> Result<Reproduction> {
        if d.component != PRODUCER || d.version != VERSION {
            return Ok(Reproduction::Unavailable("producer_version"));
        }
        if d.model.is_some() {
            return Ok(Reproduction::Unavailable("register_map"));
        }
        if self.replay_failed {
            return Ok(Reproduction::Unavailable("producer_input"));
        }
        // One snapshot pass supplies all recipes. Charge that input once and
        // count each distinct derivation evaluated against its fresh output.
        budget.producer_bytes(if self.rerun.is_some() {
            self.producer_bytes
        } else {
            0
        })?;
        if let Some(run) = self.rerun.take() {
            let fresh = match run() {
                Ok(bundles) => bundles,
                Err(e) if e.code == ErrorCode::LimitExceeded => return Err(e),
                Err(_) => {
                    self.replay_failed = true;
                    return Ok(Reproduction::Unavailable("producer_input"));
                }
            };
            for bundle in fresh {
                for reference in bundle.references.into_values() {
                    if let Reference::Derived(row) = reference {
                        self.profiles.insert(row.profile_sha256);
                        let previous = self.fresh.insert(recipe(&row)?, row.output_sha256);
                        if previous.is_some_and(|v| v != row.output_sha256) {
                            return Err(bad("ambiguous_recipe"));
                        }
                    }
                }
            }
        }
        Ok(match self.fresh.get(&recipe(d)?) {
            Some(output) => Reproduction::Output(*output),
            None if !self.profiles.contains(&d.profile_sha256) => {
                Reproduction::Unavailable("producer_profile")
            }
            None => Reproduction::Unavailable("producer_inputs"),
        })
    }
}

/// Check the union of requested references and claim fields once. With no
/// selection, check every reference. Only a successful request yields rows.
pub fn check(
    bundle: &Bundle,
    request: &str,
    sources: &BTreeMap<u32, PathBuf>,
    producer_bytes: u64,
    rerun: impl FnOnce() -> Result<Vec<Bundle>>,
) -> Result<J> {
    let r = parse(request)?;
    if digest(&r, "bundle_sha256")? != bundle.digest {
        return Err(bad("bundle_sha256"));
    }
    let bases = array(&r, "bases")?
        .map(|i| Basis::parse(&r.string(&format!("bases.{i}"))?))
        .collect::<Result<BTreeSet<_>>>()?;
    let mut explicit = array(&r, "references")?
        .map(|i| digest(&r, &format!("references.{i}")))
        .collect::<Result<BTreeSet<_>>>()?;
    let claims = array(&r, "claims")?
        .map(|i| claim(bundle, &r, i))
        .collect::<Result<Vec<_>>>()?;
    if explicit.is_empty() && claims.is_empty() {
        explicit.extend(bundle.references.keys().copied());
    }
    let requested = explicit
        .iter()
        .copied()
        .chain(claims.iter().map(|c| c.id))
        .collect::<Vec<_>>();
    let mut verifier = Verifier {
        bundle,
        sources,
        index: None,
        details: BTreeMap::new(),
        rerun: Some(rerun),
        producer_bytes,
        profiles: BTreeSet::new(),
        fresh: BTreeMap::new(),
        replay_failed: false,
    };
    let checked = reference::resolve(
        &bundle.references,
        &requested,
        &Vec::from_iter(bases),
        &mut verifier,
    )?;
    let mut results = vec![];
    let mut remaining = MAX_OUTPUT;
    let rows = explicit
        .into_iter()
        .map(|id| (id, None))
        .chain(claims.iter().enumerate().map(|(i, c)| (c.id, Some(i))));
    for (id, claim_index) in rows {
        for (&basis, &checked) in &checked[&id] {
            let outcome = match (checked, claim_index) {
                (Outcome::Verified, Some(i)) => claims[i].agrees,
                _ => checked,
            };
            let reason = outcome.reason().unwrap_or("match");
            let mut fields = vec![
                ("reference", name(&id).into()),
                ("basis", basis.as_str().into()),
                ("outcome", outcome.as_str().into()),
                ("reason", reason.into()),
            ];
            if let Some(i) = claim_index {
                fields.push(("claim", (i as u32).into()));
            }
            if basis == Basis::SourceRecords && checked != Outcome::Verified {
                if let Some((input, field)) = verifier.detail(id, reason) {
                    fields.push(("field", field.into()));
                    if reason == "object_version" {
                        if let Reference::Span(s) = &bundle.references[&input] {
                            if let Some(object) = &s.object {
                                fields.push(("object_version", object.version.as_str().into()));
                            }
                        }
                    }
                }
            }
            let row = J::object(fields);
            remaining -= row
                .encoded_len_bounded(remaining)
                .map_err(|_| Error::limit("rendered_output_bytes"))?;
            results.push(row);
        }
    }
    let response = J::object([("results", J::Array(results))]);
    response
        .encoded_len_bounded(MAX_OUTPUT - 1)
        .map_err(|_| Error::limit("rendered_output_bytes"))?;
    Ok(response)
}
