//! The best-path policy documents: the result and the canonical identities
//! its fingerprints commit to.
use crate::analysis::policy::{
    AgeRule, Comparison, MedEvidence, MedRule, PolicyCandidate, PolicyConfig, PolicyResult,
    StepResult, ORDER, RESULT_SCHEMA, STORE_BINDING_UNAVAILABLE,
};
use crate::render::claims;
use crate::session::observer::PartitionKind;
use pcap_evidence_core::{json::Json, Error, Result};

impl PolicyResult {
    /// Typed output projection for bounded outer carriers. This preserves the
    /// existing result schema and does not assert a candidate-store binding.
    pub fn to_json(&self) -> Json {
        claims::object!([
            (
                "candidate_set_fingerprint_sha256",
                self.candidate_set_fingerprint_sha256.clone().into(),
            ),
            ("candidate_store_binding", STORE_BINDING_UNAVAILABLE.into()),
            (
                "comparisons",
                Json::array(self.comparisons.iter().map(comparison_json)),
            ),
            (
                "config_fingerprint_sha256",
                self.config_fingerprint_sha256.clone().into(),
            ),
            ("config_provenance", self.config_provenance.clone().into()),
            ..claims::POLICY_RESULT_ENDPOINT,
            (
                "excluded",
                Json::array(self.excluded.iter().map(|(id, status)| {
                    Json::object([("id", id.clone().into()), ("status", status.name().into())])
                })),
            ),
            ("identity_scope", "canonical_policy_inputs_only".into()),
            ..claims::POLICY_RESULT_PROPAGATION,
            ("schema", RESULT_SCHEMA.into()),
            (
                "selected",
                self.selected.clone().map_or(Json::Null, Json::from),
            ),
            (
                "unresolved",
                Json::array(self.unresolved.iter().cloned().map(Json::from)),
            ),
        ])
    }
}

/// The canonical `pcap-evidence.bgp.best-path-policy.v1` identity of a policy
/// configuration.
pub(crate) fn config_identity_json(config: &PolicyConfig) -> Json {
    Json::object([
        ("age_rule", option_text(config.age_rule.map(age_rule_name))),
        (
            "comparison_context",
            Json::string(config.comparison_context.clone()),
        ),
        (
            "criteria_order",
            Json::array(ORDER.into_iter().map(Json::string)),
        ),
        ("med_rule", option_text(config.med_rule.map(med_rule_name))),
        (
            "missing_local_preference",
            config
                .missing_local_preference
                .map_or(Json::Null, Json::from),
        ),
        ("provenance", Json::string(config.provenance.clone())),
        (
            "schema",
            Json::string("pcap-evidence.bgp.best-path-policy.v1"),
        ),
    ])
}

/// The canonical `pcap-evidence.bgp.policy-candidate-identity.v2` identity
/// of one candidate, in the candidate set fingerprint.
pub(crate) fn candidate_identity_json(candidate: &PolicyCandidate) -> Json {
    let source = &candidate.key.scope.source;
    let scope = Json::object([
        (
            "direction",
            candidate.key.scope.direction.map_or(Json::Null, Json::from),
        ),
        ("generation", Json::int(candidate.key.scope.generation)),
        ("partition_id", Json::string(source.partition_id.clone())),
        (
            "partition_kind",
            Json::string(partition_kind_name(source.kind)),
        ),
        (
            "peer",
            candidate
                .key
                .scope
                .peer
                .as_ref()
                .map_or(Json::Null, |value| Json::string(value.clone())),
        ),
        ("session", Json::string(candidate.key.scope.session.clone())),
        ("source_id", Json::string(source.source_id.clone())),
    ]);
    let path_id = match candidate.key.path_id {
        Some(crate::rib::adj_rib_in::PathId::Absent) => {
            Json::object([("kind", Json::string("absent")), ("value", Json::Null)])
        }
        Some(crate::rib::adj_rib_in::PathId::Present(value)) => Json::object([
            ("kind", Json::string("present")),
            ("value", Json::from(value)),
        ]),
        None => Json::object([("kind", Json::string("unknown")), ("value", Json::Null)]),
    };
    let inputs = &candidate.inputs;
    let age = inputs.age.as_ref().map_or(Json::Null, |age| {
        Json::object([
            ("clock_id", Json::string(age.clock_id.clone())),
            ("observed_order", Json::int(age.observed_order)),
        ])
    });
    let med = inputs.med.map_or(Json::Null, |med| match med {
        MedEvidence::Absent => {
            Json::object([("kind", Json::string("absent")), ("value", Json::Null)])
        }
        MedEvidence::Present(value) => Json::object([
            ("kind", Json::string("present")),
            ("value", Json::from(value)),
        ]),
    });
    let inputs = Json::object([
        ("age", age),
        ("as_path_length", option_u32(inputs.as_path_length)),
        ("ebgp", option_bool(inputs.ebgp)),
        ("igp_metric", option_u32(inputs.igp_metric)),
        ("local_preference", option_u32(inputs.local_preference)),
        ("locally_originated", option_bool(inputs.locally_originated)),
        ("med", med),
        (
            "neighbor_address",
            inputs
                .neighbor_address
                .map_or(Json::Null, |value| Json::string(value.to_string())),
        ),
        ("neighboring_as", option_u32(inputs.neighboring_as)),
        ("origin", inputs.origin.map_or(Json::Null, Json::from)),
        (
            "router_id",
            inputs
                .router_id
                .map_or(Json::Null, |value| Json::string(value.to_string())),
        ),
    ]);
    Json::object([
        (
            "comparison_context",
            Json::string(candidate.comparison_context.clone()),
        ),
        ("family_afi", Json::from(candidate.key.family.afi)),
        ("family_safi", Json::from(candidate.key.family.safi)),
        ("id", Json::string(candidate.id.clone())),
        ("inputs", inputs),
        ("path_id", path_id),
        (
            "prefix",
            Json::object([
                (
                    "address",
                    Json::string(candidate.key.prefix.address.clone()),
                ),
                ("afi", Json::from(candidate.key.prefix.afi)),
                ("length", Json::from(candidate.key.prefix.length)),
                ("safi", Json::from(candidate.key.prefix.safi)),
            ]),
        ),
        (
            "schema",
            Json::string("pcap-evidence.bgp.policy-candidate-identity.v2"),
        ),
        ("scope", scope),
        ("status", Json::string(candidate.status.name())),
    ])
}

fn option_u32(value: Option<u32>) -> Json {
    value.map_or(Json::Null, Json::from)
}

fn option_bool(value: Option<bool>) -> Json {
    value.map_or(Json::Null, Json::from)
}

fn option_text(value: Option<&'static str>) -> Json {
    value.map_or(Json::Null, Json::string)
}

fn med_rule_name(value: MedRule) -> &'static str {
    match value {
        MedRule::SameNeighborAs => "same_neighbor_as",
        MedRule::CompareAll => "compare_all",
        MedRule::Skip => "skip",
    }
}

fn age_rule_name(value: AgeRule) -> &'static str {
    match value {
        AgeRule::SameClock => "same_clock",
        AgeRule::Skip => "skip",
    }
}

fn partition_kind_name(value: PartitionKind) -> &'static str {
    match value {
        PartitionKind::Captured => "captured",
        PartitionKind::Imported => "imported",
    }
}

fn step_result_name(value: StepResult) -> &'static str {
    match value {
        StepResult::Left => "left",
        StepResult::Right => "right",
        StepResult::Equal => "equal",
        StepResult::Skipped => "skipped",
        StepResult::Unresolved => "unresolved",
    }
}

pub(crate) fn comparison_json(comparison: &Comparison) -> Json {
    let steps = comparison.steps.iter().map(|step| {
        Json::object([
            ("criterion", Json::string(step.criterion)),
            (
                "left",
                step.left
                    .as_ref()
                    .map_or(Json::Null, |value| Json::string(value.clone())),
            ),
            ("reason", Json::string(step.reason)),
            ("result", Json::string(step_result_name(step.result))),
            (
                "right",
                step.right
                    .as_ref()
                    .map_or(Json::Null, |value| Json::string(value.clone())),
            ),
        ])
    });
    Json::object([
        ("left_id", Json::string(comparison.left_id.clone())),
        ("result", Json::string(step_result_name(comparison.result))),
        ("right_id", Json::string(comparison.right_id.clone())),
        ("steps", Json::array(steps)),
    ])
}

/// Write the canonical result document into `output`, or with `None`
/// only measure it; fails once it would exceed `limit` bytes.
pub(crate) fn render_canonical(
    result: &PolicyResult,
    limit: usize,
    mut output: Option<&mut String>,
) -> Result<usize> {
    let mut used = 0usize;
    append_raw(&mut output, &mut used, limit, "{")?;
    let mut first = true;
    write_member(
        &mut output,
        &mut used,
        limit,
        &mut first,
        "candidate_set_fingerprint_sha256",
        Json::string(result.candidate_set_fingerprint_sha256.clone()),
    )?;
    write_member(
        &mut output,
        &mut used,
        limit,
        &mut first,
        "candidate_store_binding",
        Json::string(STORE_BINDING_UNAVAILABLE),
    )?;
    write_member_array(
        &mut output,
        &mut used,
        limit,
        &mut first,
        "comparisons",
        result.comparisons.iter().map(comparison_json),
    )?;
    write_member(
        &mut output,
        &mut used,
        limit,
        &mut first,
        "config_fingerprint_sha256",
        Json::string(result.config_fingerprint_sha256.clone()),
    )?;
    write_member(
        &mut output,
        &mut used,
        limit,
        &mut first,
        "config_provenance",
        Json::string(result.config_provenance.clone()),
    )?;
    for (key, value) in claims::POLICY_RESULT_ENDPOINT.members() {
        write_member(&mut output, &mut used, limit, &mut first, key, value)?;
    }
    write_member_array(
        &mut output,
        &mut used,
        limit,
        &mut first,
        "excluded",
        result.excluded.iter().map(|(id, status)| {
            Json::object([
                ("id", Json::string(id.clone())),
                ("status", Json::string(status.name())),
            ])
        }),
    )?;
    write_member(
        &mut output,
        &mut used,
        limit,
        &mut first,
        "identity_scope",
        Json::string("canonical_policy_inputs_only"),
    )?;
    for (key, value) in claims::POLICY_RESULT_PROPAGATION.members() {
        write_member(&mut output, &mut used, limit, &mut first, key, value)?;
    }
    write_member(
        &mut output,
        &mut used,
        limit,
        &mut first,
        "schema",
        Json::string(RESULT_SCHEMA),
    )?;
    write_member(
        &mut output,
        &mut used,
        limit,
        &mut first,
        "selected",
        result
            .selected
            .as_ref()
            .map_or(Json::Null, |value| Json::string(value.clone())),
    )?;
    write_member_array(
        &mut output,
        &mut used,
        limit,
        &mut first,
        "unresolved",
        result.unresolved.iter().cloned().map(Json::string),
    )?;
    append_raw(&mut output, &mut used, limit, "}")?;
    Ok(used)
}

fn write_member(
    output: &mut Option<&mut String>,
    used: &mut usize,
    limit: usize,
    first: &mut bool,
    key: &'static str,
    value: Json,
) -> Result<()> {
    write_key(output, used, limit, first, key)?;
    append_raw(output, used, limit, ":")?;
    append_json(output, used, limit, value)
}

fn write_member_array(
    output: &mut Option<&mut String>,
    used: &mut usize,
    limit: usize,
    first: &mut bool,
    key: &'static str,
    values: impl Iterator<Item = Json>,
) -> Result<()> {
    write_key(output, used, limit, first, key)?;
    append_raw(output, used, limit, ":")?;
    append_raw(output, used, limit, "[")?;
    for (index, value) in values.enumerate() {
        if index != 0 {
            append_raw(output, used, limit, ",")?;
        }
        append_json(output, used, limit, value)?;
    }
    append_raw(output, used, limit, "]")
}

fn write_key(
    output: &mut Option<&mut String>,
    used: &mut usize,
    limit: usize,
    first: &mut bool,
    key: &'static str,
) -> Result<()> {
    if !*first {
        append_raw(output, used, limit, ",")?;
    }
    *first = false;
    append_json(output, used, limit, Json::string(key))
}

fn append_json(
    output: &mut Option<&mut String>,
    used: &mut usize,
    limit: usize,
    value: Json,
) -> Result<()> {
    let remaining = limit
        .checked_sub(*used)
        .ok_or_else(|| Error::limit("bgp_policy_output_bytes"))?;
    let size = value
        .encoded_len_bounded(remaining)
        .map_err(|_| Error::limit("bgp_policy_output_bytes"))?;
    if let Some(output) = output.as_mut() {
        value
            .append_bounded(output, limit)
            .map_err(|_| Error::limit("bgp_policy_output_bytes"))?;
    }
    *used = used
        .checked_add(size)
        .ok_or_else(|| Error::limit("bgp_policy_output_bytes"))?;
    Ok(())
}

fn append_raw(
    output: &mut Option<&mut String>,
    used: &mut usize,
    limit: usize,
    value: &str,
) -> Result<()> {
    let next = used
        .checked_add(value.len())
        .ok_or_else(|| Error::limit("bgp_policy_output_bytes"))?;
    if next > limit {
        return Err(Error::limit("bgp_policy_output_bytes"));
    }
    if let Some(output) = output.as_mut() {
        output
            .try_reserve(value.len())
            .map_err(|_| Error::limit("bgp_policy_output_allocation"))?;
        output.push_str(value);
    }
    *used = next;
    Ok(())
}
