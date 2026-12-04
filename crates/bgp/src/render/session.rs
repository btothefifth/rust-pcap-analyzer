//! The session layout document a decoded message carries.
use crate::render::claims;
use crate::session::layout::SessionState;
use crate::wire::LayoutContext;
use pcap_evidence_core::json::Json;

/// The `pcap-evidence.bgp.producer-context.v2` document of a session's
/// layout evidence: the capability layout `context` derived from `state`
/// under `basis`, and with `scoped` the OPEN sides it came from.
pub(crate) fn producer_context(
    state: &SessionState,
    context: &LayoutContext,
    basis: &'static str,
    scoped: bool,
) -> Json {
    let width = context.asn_width;
    claims::object!([
        ("schema", "pcap-evidence.bgp.producer-context.v2".into()),
        ("scope_bound", scoped.into()),
        (
            "asn_width",
            if width == 0 {
                Json::Null
            } else {
                crate::render::asn_width(width)
            },
        ),
        ("asn_width_basis", basis.into()),
        (
            "capability_layout",
            Json::object([
                (
                    "multiprotocol",
                    Json::array(context.mp.iter().map(|(afi, safi)| {
                        Json::object([("afi", (*afi).into()), ("safi", (*safi).into())])
                    })),
                ),
                (
                    "add_path",
                    Json::array(context.add_path.iter().map(|(direction, afi, safi)| {
                        Json::object([
                            ("direction", (*direction).into()),
                            ("afi", (*afi).into()),
                            ("safi", (*safi).into()),
                        ])
                    })),
                ),
                (
                    "unresolved_add_path",
                    Json::array(context.unresolved_add_path.iter().map(
                        |(direction, afi, safi)| {
                            Json::object([
                                ("direction", (*direction).into()),
                                ("afi", (*afi).into()),
                                ("safi", (*safi).into()),
                            ])
                        },
                    )),
                ),
                ("extended_messages", context.extended_messages.into()),
                (
                    "extended_message_senders",
                    Json::array(
                        context
                            .extended_message_senders
                            .iter()
                            .map(|direction| (*direction).into()),
                    ),
                ),
                ("enhanced_refresh", context.enhanced_refresh.into()),
                (
                    "enhanced_refresh_senders",
                    Json::array(
                        context
                            .enhanced_refresh_senders
                            .iter()
                            .map(|direction| (*direction).into()),
                    ),
                ),
                ("basis", basis.into()),
            ]),
        ),
        (
            "open_sides",
            if scoped {
                Json::array(state.opens.iter().map(|(direction, opens)| {
                    Json::object([
                        ("direction", (*direction).into()),
                        (
                            "advertised_asn_width",
                            if state.unambiguous_open(*direction).is_some() {
                                crate::render::asn_width(state.asn_width(*direction))
                            } else {
                                Json::Null
                            },
                        ),
                        (
                            "observations",
                            Json::array(opens.iter().map(|o| o.witness.value.clone())),
                        ),
                    ])
                }))
            } else {
                Json::Array(Vec::new())
            },
        ),
        ..claims::PRODUCER_CONTEXT,
    ])
}
