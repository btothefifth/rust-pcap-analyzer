//! `protocol.message` data: one type per shape a built-in plugin emits, and
//! the open-ended data of any other plugin.
use crate::plugin::Role;
use pcap_evidence_core::{json::Json, provenance::Evidence};

/// The data of a `protocol.message` event.
#[derive(Clone, Debug)]
pub enum Message {
    Dnp3Link(Dnp3Link),
    Dnp3Application(Dnp3Application),
    /// An application fragment no message took.
    Dnp3Fragment(Dnp3FragmentSemantics),
    Dnp3ConfirmationFragment(Dnp3ConfirmationFragment),
    Modbus(Modbus),
    TlsRecord(TlsRecord),
    /// Data a plugin supplies through `Output::message`, rendered as given.
    Plugin(Json),
}
impl Message {
    pub fn json(&self) -> Json {
        match self {
            Self::Dnp3Link(m) => m.json(),
            Self::Dnp3Application(m) => m.json(),
            Self::Dnp3Fragment(m) => m.unmatched_json(),
            Self::Dnp3ConfirmationFragment(m) => m.json(),
            Self::Modbus(m) => m.json(),
            Self::TlsRecord(m) => m.json(),
            Self::Plugin(data) => data.clone(),
        }
    }
}
impl From<Json> for Message {
    fn from(data: Json) -> Self {
        Self::Plugin(data)
    }
}

/// One DNP3 link frame.
#[derive(Clone, Debug)]
pub struct Dnp3Link {
    pub control: u8,
    pub function_name: &'static str,
    pub source: u16,
    pub destination: u16,
    pub broadcast: bool,
    pub destination_address_kind: &'static str,
    pub broadcast_confirm_policy: Option<&'static str>,
    /// The link workflow report, as the protocol projected it.
    pub link_workflow: Json,
}
impl Dnp3Link {
    pub fn json(&self) -> Json {
        Json::object([
            ("layer", "link".into()),
            ("control", self.control.into()),
            ("function_name", self.function_name.into()),
            ("source", self.source.into()),
            ("destination", self.destination.into()),
            ("broadcast", self.broadcast.into()),
            (
                "destination_address_kind",
                self.destination_address_kind.into(),
            ),
            (
                "broadcast_confirm_policy",
                self.broadcast_confirm_policy.map_or(Json::Null, Json::from),
            ),
            ("link_workflow", self.link_workflow.clone()),
        ])
    }
}

/// The object and workflow projections of one DNP3 application fragment.
#[derive(Clone, Debug)]
pub struct Dnp3FragmentSemantics {
    /// The fragment's index in its decode.
    pub fragment_index: usize,
    pub object_fields: Json,
    pub application_workflow: Json,
}
impl Dnp3FragmentSemantics {
    /// The fragment as one of its message's `object_semantic_subsets`.
    pub fn json(&self) -> Json {
        Json::object([
            ("fragment_index", Json::int(self.fragment_index)),
            ("object_fields", self.object_fields.clone()),
            ("application_workflow", self.application_workflow.clone()),
        ])
    }
    /// The fragment as a message of its own: no message took it.
    pub fn unmatched_json(&self) -> Json {
        Json::object([
            ("layer", "application_fragment".into()),
            ("fragment_index", Json::int(self.fragment_index)),
            (
                "reason",
                "unmatched_or_conflicting_application_fragment".into(),
            ),
            ("object_fields", self.object_fields.clone()),
            ("application_workflow", self.application_workflow.clone()),
        ])
    }
}

/// The source evidence of one fragment of a DNP3 application message.
#[derive(Clone, Debug)]
pub struct Dnp3FragmentEvidence {
    pub fragment_index: usize,
    pub control: u8,
    pub function: u8,
    pub sequence: u8,
    pub first: bool,
    pub final_fragment: bool,
    /// The fragment's object bytes.
    pub objects: Evidence,
    /// The whole fragment.
    pub raw: Evidence,
}
impl Dnp3FragmentEvidence {
    pub fn json(&self) -> Json {
        Json::object([
            ("fragment_index", Json::int(self.fragment_index)),
            ("control", self.control.into()),
            ("function", self.function.into()),
            ("sequence", self.sequence.into()),
            ("first", self.first.into()),
            ("final", self.final_fragment.into()),
            ("objects", self.objects.json()),
            ("raw", self.raw.json()),
        ])
    }
}

/// One DNP3 application message: its fragments, assembled.
#[derive(Clone, Debug)]
pub struct Dnp3Application {
    pub source: u16,
    pub destination: u16,
    pub function: u8,
    pub function_name: &'static str,
    pub sequence: u8,
    pub class: &'static str,
    pub complete: bool,
    pub pairing_eligibility: &'static str,
    /// The assembled message's object projection.
    pub object_semantic_subset: Json,
    pub object_semantic_subsets: Vec<Dnp3FragmentSemantics>,
    /// The assembled object bytes.
    pub application_object_evidence: Evidence,
    pub application_fragment_evidence: Vec<Dnp3FragmentEvidence>,
    pub transport_scope: &'static str,
}
impl Dnp3Application {
    pub fn json(&self) -> Json {
        Json::object([
            ("layer", "application_message".into()),
            ("source", self.source.into()),
            ("destination", self.destination.into()),
            ("function", self.function.into()),
            ("function_name", self.function_name.into()),
            ("sequence", self.sequence.into()),
            ("class", self.class.into()),
            ("complete", self.complete.into()),
            ("pairing_eligibility", self.pairing_eligibility.into()),
            (
                "object_semantics",
                "bounded_source_bound_non_secure_subset".into(),
            ),
            (
                "object_semantic_subset",
                self.object_semantic_subset.clone(),
            ),
            (
                "object_semantic_subsets",
                Json::array(
                    self.object_semantic_subsets
                        .iter()
                        .map(Dnp3FragmentSemantics::json),
                ),
            ),
            (
                "application_object_evidence",
                self.application_object_evidence.json(),
            ),
            (
                "application_fragment_evidence",
                Json::array(
                    self.application_fragment_evidence
                        .iter()
                        .map(Dnp3FragmentEvidence::json),
                ),
            ),
            ("transport_scope", self.transport_scope.into()),
        ])
    }
}

/// A confirmation-relevant DNP3 fragment, verified for the confirmation
/// correlator.
#[derive(Clone, Debug)]
pub struct Dnp3ConfirmationFragment {
    pub function_name: &'static str,
    pub function: u8,
    pub sequence: u8,
    pub unsolicited_namespace: bool,
    pub source: u16,
    pub destination: u16,
    pub link_direction: bool,
}
impl Dnp3ConfirmationFragment {
    pub fn json(&self) -> Json {
        Json::object([
            ("projection", "dnp3_confirmation_fragment".into()),
            ("function_name", self.function_name.into()),
            ("function", self.function.into()),
            ("sequence", self.sequence.into()),
            ("unsolicited_namespace", self.unsolicited_namespace.into()),
            ("source", self.source.into()),
            ("destination", self.destination.into()),
            ("link_direction", self.link_direction.into()),
            ("scope", "one_stream_session_generation".into()),
        ])
    }
}

/// One Modbus/TCP ADU.
#[derive(Clone, Debug)]
pub struct Modbus {
    pub transaction_id: u16,
    pub unit: u8,
    pub function: u8,
    /// From the configured server port only.
    pub role: Role,
    pub role_from_configuration: bool,
    pub request_shape_valid: bool,
    pub response_shape_valid: bool,
    pub semantics_supported: bool,
    pub boundary_verified: bool,
    /// The field report, as the protocol projected it.
    pub semantic_subset: Json,
}
impl Modbus {
    pub fn json(&self) -> Json {
        Json::object([
            ("transaction_id", self.transaction_id.into()),
            ("unit", self.unit.into()),
            ("function", self.function.into()),
            ("role", self.role.as_str().into()),
            (
                "role_from_configuration",
                self.role_from_configuration.into(),
            ),
            ("request_shape_valid", self.request_shape_valid.into()),
            ("response_shape_valid", self.response_shape_valid.into()),
            ("semantics_supported", self.semantics_supported.into()),
            ("boundary_verified", self.boundary_verified.into()),
            ("semantic_subset", self.semantic_subset.clone()),
        ])
    }
}

/// One TLS record header; the record is not decrypted.
#[derive(Clone, Debug)]
pub struct TlsRecord {
    pub record_type: u8,
    pub legacy_record_version: u16,
    pub record_length: u16,
}
impl TlsRecord {
    pub fn json(&self) -> Json {
        Json::object([
            ("record_type", self.record_type.into()),
            ("legacy_record_version", self.legacy_record_version.into()),
            ("record_length", self.record_length.into()),
            ("decrypted", false.into()),
        ])
    }
}
