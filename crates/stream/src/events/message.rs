//! `protocol.message` data: one type per shape a built-in plugin emits, and
//! the open-ended data of any other plugin.
use crate::plugin::Role;
use pcap_evidence_core::{
    json::{Json, JsonBuf},
    provenance::Evidence,
    Result,
};

/// The data of a `protocol.message` event.
#[derive(Clone, Debug)]
pub enum Message {
    Dnp3Link(Dnp3Link),
    Dnp3Application(Dnp3Application),
    /// An application fragment no message took.
    Dnp3Fragment(Dnp3FragmentSemantics),
    Dnp3ConfirmationFragment(Dnp3ConfirmationFragment),
    Modbus(Modbus),
    Iec104(Iec104),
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
            Self::Iec104(m) => m.json(),
            Self::TlsRecord(m) => m.json(),
            Self::Plugin(data) => data.clone(),
        }
    }
    /// Write the object's fields (without surrounding `{}`) directly into `out`,
    /// returning `true` if at least one member was written (or `Ok(None)` if
    /// `Plugin(data)` is not an object). Avoids deep-cloning nested `Json` reports.
    pub(crate) fn write_object_fields(&self, out: &mut JsonBuf<'_>) -> Result<Option<bool>> {
        match self {
            Self::Dnp3Link(m) => {
                m.write_fields(out)?;
                Ok(Some(true))
            }
            Self::Dnp3Application(m) => {
                m.write_fields(out)?;
                Ok(Some(true))
            }
            Self::Dnp3Fragment(m) => {
                m.write_unmatched_fields(out)?;
                Ok(Some(true))
            }
            Self::Dnp3ConfirmationFragment(m) => {
                m.write_fields(out)?;
                Ok(Some(true))
            }
            Self::Modbus(m) => {
                m.write_fields(out)?;
                Ok(Some(true))
            }
            Self::Iec104(m) => {
                m.write_fields(out)?;
                Ok(Some(true))
            }
            Self::TlsRecord(m) => {
                m.write_fields(out)?;
                Ok(Some(true))
            }
            Self::Plugin(Json::Object(fields)) => {
                for (i, (k, v)) in fields.iter().enumerate() {
                    out.key(k, i == 0)?;
                    out.value(v)?;
                }
                Ok(Some(!fields.is_empty()))
            }
            Self::Plugin(_) => Ok(None),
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
    pub(crate) fn write_fields(&self, out: &mut JsonBuf<'_>) -> Result<()> {
        out.raw("\"layer\":\"link\",\"control\":")?;
        out.u64(u64::from(self.control))?;
        out.raw(",\"function_name\":")?;
        out.string(self.function_name)?;
        out.raw(",\"source\":")?;
        out.u64(u64::from(self.source))?;
        out.raw(",\"destination\":")?;
        out.u64(u64::from(self.destination))?;
        out.raw(",\"broadcast\":")?;
        out.boolean(self.broadcast)?;
        out.raw(",\"destination_address_kind\":")?;
        out.string(self.destination_address_kind)?;
        out.raw(",\"broadcast_confirm_policy\":")?;
        match self.broadcast_confirm_policy {
            Some(v) => out.string(v)?,
            None => out.null()?,
        }
        out.raw(",\"link_workflow\":")?;
        out.value(&self.link_workflow)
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
    pub(crate) fn write_json(&self, out: &mut JsonBuf<'_>) -> Result<()> {
        out.raw("{\"fragment_index\":")?;
        out.quoted_usize(self.fragment_index)?;
        out.raw(",\"object_fields\":")?;
        out.value(&self.object_fields)?;
        out.raw(",\"application_workflow\":")?;
        out.value(&self.application_workflow)?;
        out.raw("}")
    }
    pub(crate) fn write_unmatched_fields(&self, out: &mut JsonBuf<'_>) -> Result<()> {
        out.raw("\"layer\":\"application_fragment\",\"fragment_index\":")?;
        out.quoted_usize(self.fragment_index)?;
        out.raw(
            ",\"reason\":\"unmatched_or_conflicting_application_fragment\",\"object_fields\":",
        )?;
        out.value(&self.object_fields)?;
        out.raw(",\"application_workflow\":")?;
        out.value(&self.application_workflow)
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
    pub(crate) fn write_json(&self, out: &mut JsonBuf<'_>) -> Result<()> {
        out.raw("{\"fragment_index\":")?;
        out.quoted_usize(self.fragment_index)?;
        out.raw(",\"control\":")?;
        out.u64(u64::from(self.control))?;
        out.raw(",\"function\":")?;
        out.u64(u64::from(self.function))?;
        out.raw(",\"sequence\":")?;
        out.u64(u64::from(self.sequence))?;
        out.raw(",\"first\":")?;
        out.boolean(self.first)?;
        out.raw(",\"final\":")?;
        out.boolean(self.final_fragment)?;
        out.raw(",\"objects\":")?;
        self.objects.write_json(out)?;
        out.raw(",\"raw\":")?;
        self.raw.write_json(out)?;
        out.raw("}")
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
    pub(crate) fn write_fields(&self, out: &mut JsonBuf<'_>) -> Result<()> {
        out.raw("\"layer\":\"application_message\",\"source\":")?;
        out.u64(u64::from(self.source))?;
        out.raw(",\"destination\":")?;
        out.u64(u64::from(self.destination))?;
        out.raw(",\"function\":")?;
        out.u64(u64::from(self.function))?;
        out.raw(",\"function_name\":")?;
        out.string(self.function_name)?;
        out.raw(",\"sequence\":")?;
        out.u64(u64::from(self.sequence))?;
        out.raw(",\"class\":")?;
        out.string(self.class)?;
        out.raw(",\"complete\":")?;
        out.boolean(self.complete)?;
        out.raw(",\"pairing_eligibility\":")?;
        out.string(self.pairing_eligibility)?;
        out.raw(",\"object_semantics\":\"bounded_source_bound_non_secure_subset\",\"object_semantic_subset\":")?;
        out.value(&self.object_semantic_subset)?;
        out.raw(",\"object_semantic_subsets\":[")?;
        for (i, item) in self.object_semantic_subsets.iter().enumerate() {
            if i != 0 {
                out.raw(",")?;
            }
            item.write_json(out)?;
        }
        out.raw("],\"application_object_evidence\":")?;
        self.application_object_evidence.write_json(out)?;
        out.raw(",\"application_fragment_evidence\":[")?;
        for (i, item) in self.application_fragment_evidence.iter().enumerate() {
            if i != 0 {
                out.raw(",")?;
            }
            item.write_json(out)?;
        }
        out.raw("],\"transport_scope\":")?;
        out.string(self.transport_scope)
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
    pub(crate) fn write_fields(&self, out: &mut JsonBuf<'_>) -> Result<()> {
        out.raw("\"projection\":\"dnp3_confirmation_fragment\",\"function_name\":")?;
        out.string(self.function_name)?;
        out.raw(",\"function\":")?;
        out.u64(u64::from(self.function))?;
        out.raw(",\"sequence\":")?;
        out.u64(u64::from(self.sequence))?;
        out.raw(",\"unsolicited_namespace\":")?;
        out.boolean(self.unsolicited_namespace)?;
        out.raw(",\"source\":")?;
        out.u64(u64::from(self.source))?;
        out.raw(",\"destination\":")?;
        out.u64(u64::from(self.destination))?;
        out.raw(",\"link_direction\":")?;
        out.boolean(self.link_direction)?;
        out.raw(",\"scope\":\"one_stream_session_generation\"")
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
    pub(crate) fn write_fields(&self, out: &mut JsonBuf<'_>) -> Result<()> {
        out.raw("\"transaction_id\":")?;
        out.u64(u64::from(self.transaction_id))?;
        out.raw(",\"unit\":")?;
        out.u64(u64::from(self.unit))?;
        out.raw(",\"function\":")?;
        out.u64(u64::from(self.function))?;
        out.raw(",\"role\":")?;
        out.string(self.role.as_str())?;
        out.raw(",\"role_from_configuration\":")?;
        out.boolean(self.role_from_configuration)?;
        out.raw(",\"request_shape_valid\":")?;
        out.boolean(self.request_shape_valid)?;
        out.raw(",\"response_shape_valid\":")?;
        out.boolean(self.response_shape_valid)?;
        out.raw(",\"semantics_supported\":")?;
        out.boolean(self.semantics_supported)?;
        out.raw(",\"boundary_verified\":")?;
        out.boolean(self.boundary_verified)?;
        out.raw(",\"semantic_subset\":")?;
        out.value(&self.semantic_subset)
    }
}

/// One IEC 60870-5-104 APDU.
#[derive(Clone, Debug)]
pub struct Iec104 {
    pub format: &'static str,
    pub send_sequence: Option<u16>,
    pub receive_sequence: Option<u16>,
    pub u_function: Option<u8>,
    pub u_function_name: Option<&'static str>,
    pub type_id: Option<u8>,
    pub type_name: Option<&'static str>,
    pub cause: Option<u8>,
    pub cause_name: Option<&'static str>,
    pub negative_confirm: Option<bool>,
    pub test: Option<bool>,
    pub originator: Option<u8>,
    pub common_address: Option<u16>,
    pub object_count: Option<u8>,
    pub sequential: Option<bool>,
    pub class: &'static str,
    pub boundary_verified: bool,
    pub semantic_subset: Json,
}
impl Iec104 {
    pub fn json(&self) -> Json {
        Json::object([
            ("format", self.format.into()),
            (
                "send_sequence",
                self.send_sequence.map_or(Json::Null, Json::from),
            ),
            (
                "receive_sequence",
                self.receive_sequence.map_or(Json::Null, Json::from),
            ),
            ("u_function", self.u_function.map_or(Json::Null, Json::from)),
            (
                "u_function_name",
                self.u_function_name.map_or(Json::Null, Json::from),
            ),
            ("type_id", self.type_id.map_or(Json::Null, Json::from)),
            ("type_name", self.type_name.map_or(Json::Null, Json::from)),
            ("cause", self.cause.map_or(Json::Null, Json::from)),
            ("cause_name", self.cause_name.map_or(Json::Null, Json::from)),
            (
                "negative_confirm",
                self.negative_confirm.map_or(Json::Null, Json::from),
            ),
            ("test", self.test.map_or(Json::Null, Json::from)),
            ("originator", self.originator.map_or(Json::Null, Json::from)),
            (
                "common_address",
                self.common_address.map_or(Json::Null, Json::from),
            ),
            (
                "object_count",
                self.object_count.map_or(Json::Null, Json::from),
            ),
            ("sequential", self.sequential.map_or(Json::Null, Json::from)),
            ("class", self.class.into()),
            ("boundary_verified", self.boundary_verified.into()),
            ("semantic_subset", self.semantic_subset.clone()),
        ])
    }
    pub(crate) fn write_fields(&self, out: &mut JsonBuf<'_>) -> Result<()> {
        out.raw("\"format\":")?;
        out.string(self.format)?;
        out.raw(",\"send_sequence\":")?;
        match self.send_sequence {
            Some(v) => out.u64(u64::from(v))?,
            None => out.raw("null")?,
        }
        out.raw(",\"receive_sequence\":")?;
        match self.receive_sequence {
            Some(v) => out.u64(u64::from(v))?,
            None => out.raw("null")?,
        }
        out.raw(",\"u_function\":")?;
        match self.u_function {
            Some(v) => out.u64(u64::from(v))?,
            None => out.raw("null")?,
        }
        out.raw(",\"u_function_name\":")?;
        match self.u_function_name {
            Some(v) => out.string(v)?,
            None => out.raw("null")?,
        }
        out.raw(",\"type_id\":")?;
        match self.type_id {
            Some(v) => out.u64(u64::from(v))?,
            None => out.raw("null")?,
        }
        out.raw(",\"type_name\":")?;
        match self.type_name {
            Some(v) => out.string(v)?,
            None => out.raw("null")?,
        }
        out.raw(",\"cause\":")?;
        match self.cause {
            Some(v) => out.u64(u64::from(v))?,
            None => out.raw("null")?,
        }
        out.raw(",\"cause_name\":")?;
        match self.cause_name {
            Some(v) => out.string(v)?,
            None => out.raw("null")?,
        }
        out.raw(",\"negative_confirm\":")?;
        match self.negative_confirm {
            Some(v) => out.boolean(v)?,
            None => out.raw("null")?,
        }
        out.raw(",\"test\":")?;
        match self.test {
            Some(v) => out.boolean(v)?,
            None => out.raw("null")?,
        }
        out.raw(",\"originator\":")?;
        match self.originator {
            Some(v) => out.u64(u64::from(v))?,
            None => out.raw("null")?,
        }
        out.raw(",\"common_address\":")?;
        match self.common_address {
            Some(v) => out.u64(u64::from(v))?,
            None => out.raw("null")?,
        }
        out.raw(",\"object_count\":")?;
        match self.object_count {
            Some(v) => out.u64(u64::from(v))?,
            None => out.raw("null")?,
        }
        out.raw(",\"sequential\":")?;
        match self.sequential {
            Some(v) => out.boolean(v)?,
            None => out.raw("null")?,
        }
        out.raw(",\"class\":")?;
        out.string(self.class)?;
        out.raw(",\"boundary_verified\":")?;
        out.boolean(self.boundary_verified)?;
        out.raw(",\"semantic_subset\":")?;
        out.value(&self.semantic_subset)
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
    pub(crate) fn write_fields(&self, out: &mut JsonBuf<'_>) -> Result<()> {
        out.raw("\"record_type\":")?;
        out.u64(u64::from(self.record_type))?;
        out.raw(",\"legacy_record_version\":")?;
        out.u64(u64::from(self.legacy_record_version))?;
        out.raw(",\"record_length\":")?;
        out.u64(u64::from(self.record_length))?;
        out.raw(",\"decrypted\":false")
    }
}
