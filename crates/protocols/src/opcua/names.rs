//! Selected OPC Foundation UA-Nodeset Schema identifiers. Keep the wire
//! number even when a label is available. Unrecognized codes have no label.
pub(super) fn status(code: u32) -> Option<&'static str> {
    // The bottom 16 bits carry qualifiers, not the subcode.
    Some(match code >> 16 {
        0x0000 => "Good",
        0x4000 => "Uncertain",
        0x8000 => "Bad",
        0x801f => "BadUserAccessDenied",
        0x8033 => "BadNodeIdInvalid",
        0x8034 => "BadNodeIdUnknown",
        0x8035 => "BadAttributeIdInvalid",
        0x8036 => "BadIndexRangeInvalid",
        0x8037 => "BadIndexRangeNoData",
        0x803a => "BadNotReadable",
        0x803b => "BadNotWritable",
        0x8074 => "BadTypeMismatch",
        0x807d => "BadTcpServerTooBusy",
        0x807e => "BadTcpMessageTypeInvalid",
        0x807f => "BadTcpSecureChannelUnknown",
        0x8080 => "BadTcpMessageTooLarge",
        0x8081 => "BadTcpNotEnoughResources",
        0x8082 => "BadTcpInternalError",
        0x8083 => "BadTcpEndpointUrlInvalid",
        _ => return None,
    })
}

pub(super) fn severity(code: u32) -> &'static str {
    match code >> 30 {
        0 => "Good",
        1 => "Uncertain",
        2 => "Bad",
        _ => "Reserved",
    }
}

pub(super) fn attribute(id: u32) -> Option<&'static str> {
    const NAMES: [&str; 27] = [
        "NodeId",
        "NodeClass",
        "BrowseName",
        "DisplayName",
        "Description",
        "WriteMask",
        "UserWriteMask",
        "IsAbstract",
        "Symmetric",
        "InverseName",
        "ContainsNoLoops",
        "EventNotifier",
        "Value",
        "DataType",
        "ValueRank",
        "ArrayDimensions",
        "AccessLevel",
        "UserAccessLevel",
        "MinimumSamplingInterval",
        "Historizing",
        "Executable",
        "UserExecutable",
        "DataTypeDefinition",
        "RolePermissions",
        "UserRolePermissions",
        "AccessRestrictions",
        "AccessLevelEx",
    ];
    NAMES.get(id.checked_sub(1)? as usize).copied()
}

/// Namespace zero, Default Binary encoding NodeIds. Direction selects the
/// appropriate header grammar, independently of the observed TCP direction.
pub(super) fn service(id: u32) -> Option<(&'static str, bool)> {
    Some(match id {
        397 => ("ServiceFault", true),
        446 => ("OpenSecureChannelRequest", false),
        449 => ("OpenSecureChannelResponse", true),
        452 => ("CloseSecureChannelRequest", false),
        455 => ("CloseSecureChannelResponse", true),
        461 => ("CreateSessionRequest", false),
        464 => ("CreateSessionResponse", true),
        467 => ("ActivateSessionRequest", false),
        470 => ("ActivateSessionResponse", true),
        527 => ("BrowseRequest", false),
        530 => ("BrowseResponse", true),
        631 => ("ReadRequest", false),
        634 => ("ReadResponse", true),
        673 => ("WriteRequest", false),
        676 => ("WriteResponse", true),
        _ => return None,
    })
}
