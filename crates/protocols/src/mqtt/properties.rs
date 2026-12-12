//! MQTT 5.0 §2.2.2, Table 2-4 and the packet-specific constraints in §3.
//! Only integer values leave the parser. Text and binary data stay in the capture.
use super::{invalid, string, topic, utf8, variable, Sender};
use crate::{
    framing::{bad, be32, over_bound, service::add, Frame},
    json::Json,
    Reader, Result,
};

const MAX_PROPERTIES: usize = 128;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Context {
    Connect,
    Will,
    Connack { reason: u8 },
    Publish { from: Sender, empty_topic: bool },
    Subscribe,
    Unsubscribe,
    // PUBACK, PUBREC, PUBREL, PUBCOMP, SUBACK and UNSUBACK.
    Reply,
    Disconnect { from: Option<Sender>, reason: u8 },
    Auth,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PropertyId {
    PayloadFormatIndicator,
    MessageExpiryInterval,
    ContentType,
    ResponseTopic,
    CorrelationData,
    SubscriptionIdentifier,
    SessionExpiryInterval,
    AssignedClientIdentifier,
    ServerKeepAlive,
    AuthenticationMethod,
    AuthenticationData,
    RequestProblemInformation,
    WillDelayInterval,
    RequestResponseInformation,
    ResponseInformation,
    ServerReference,
    ReasonString,
    ReceiveMaximum,
    TopicAliasMaximum,
    TopicAlias,
    MaximumQos,
    RetainAvailable,
    UserProperty,
    MaximumPacketSize,
    WildcardSubscriptionAvailable,
    SubscriptionIdentifierAvailable,
    SharedSubscriptionAvailable,
}

#[derive(Clone, Copy)]
enum Encoding {
    Byte,
    TwoByte,
    FourByte,
    Variable,
    Utf8,
    Binary,
    Pair,
}

impl Encoding {
    fn as_str(self) -> &'static str {
        match self {
            Self::Byte => "byte",
            Self::TwoByte => "two_byte_integer",
            Self::FourByte => "four_byte_integer",
            Self::Variable => "variable_byte_integer",
            Self::Utf8 => "utf8_string",
            Self::Binary => "binary_data",
            Self::Pair => "utf8_string_pair",
        }
    }
}

impl PropertyId {
    fn identify(id: usize, context: Context) -> Result<Self> {
        use Context::*;
        use PropertyId::*;
        Ok(match (id, context) {
            (0x01, Publish { .. } | Will) => PayloadFormatIndicator,
            (0x02, Publish { .. } | Will) => MessageExpiryInterval,
            (0x03, Publish { .. } | Will) => ContentType,
            (0x08, Publish { .. } | Will) => ResponseTopic,
            (0x09, Publish { .. } | Will) => CorrelationData,
            (
                0x0b,
                Publish {
                    from: Sender::Server,
                    ..
                }
                | Subscribe,
            ) => SubscriptionIdentifier,
            (
                0x11,
                Connect
                | Connack { .. }
                | Disconnect {
                    from: None | Some(Sender::Client),
                    ..
                },
            ) => SessionExpiryInterval,
            (0x12, Connack { .. }) => AssignedClientIdentifier,
            (0x13, Connack { .. }) => ServerKeepAlive,
            (0x15, Connect | Connack { .. } | Auth) => AuthenticationMethod,
            (0x16, Connect | Connack { .. } | Auth) => AuthenticationData,
            (0x17, Connect) => RequestProblemInformation,
            (0x18, Will) => WillDelayInterval,
            (0x19, Connect) => RequestResponseInformation,
            (0x1a, Connack { .. }) => ResponseInformation,
            (
                0x1c,
                Connack {
                    reason: 0x9c | 0x9d,
                }
                | Disconnect {
                    from: None | Some(Sender::Server),
                    reason: 0x9c | 0x9d,
                },
            ) => ServerReference,
            (0x1f, Connack { .. } | Reply | Disconnect { .. } | Auth) => ReasonString,
            (0x21, Connect | Connack { .. }) => ReceiveMaximum,
            (0x22, Connect | Connack { .. }) => TopicAliasMaximum,
            (0x23, Publish { .. }) => TopicAlias,
            (0x24, Connack { .. }) => MaximumQos,
            (0x25, Connack { .. }) => RetainAvailable,
            (0x26, _) => UserProperty,
            (0x27, Connect | Connack { .. }) => MaximumPacketSize,
            (0x28, Connack { .. }) => WildcardSubscriptionAvailable,
            (0x29, Connack { .. }) => SubscriptionIdentifierAvailable,
            (0x2a, Connack { .. }) => SharedSubscriptionAvailable,
            _ => return Err(bad("mqtt_property", "unknown or misplaced property")),
        })
    }

    fn descriptor(self) -> (&'static str, Encoding) {
        use Encoding::*;
        use PropertyId::*;
        match self {
            PayloadFormatIndicator => ("payload_format_indicator", Byte),
            MessageExpiryInterval => ("message_expiry_interval", FourByte),
            ContentType => ("content_type", Utf8),
            ResponseTopic => ("response_topic", Utf8),
            CorrelationData => ("correlation_data", Binary),
            SubscriptionIdentifier => ("subscription_identifier", Variable),
            SessionExpiryInterval => ("session_expiry_interval", FourByte),
            AssignedClientIdentifier => ("assigned_client_identifier", Utf8),
            ServerKeepAlive => ("server_keep_alive", TwoByte),
            AuthenticationMethod => ("authentication_method", Utf8),
            AuthenticationData => ("authentication_data", Binary),
            RequestProblemInformation => ("request_problem_information", Byte),
            WillDelayInterval => ("will_delay_interval", FourByte),
            RequestResponseInformation => ("request_response_information", Byte),
            ResponseInformation => ("response_information", Utf8),
            ServerReference => ("server_reference", Utf8),
            ReasonString => ("reason_string", Utf8),
            ReceiveMaximum => ("receive_maximum", TwoByte),
            TopicAliasMaximum => ("topic_alias_maximum", TwoByte),
            TopicAlias => ("topic_alias", TwoByte),
            MaximumQos => ("maximum_qos", Byte),
            RetainAvailable => ("retain_available", Byte),
            UserProperty => ("user_property", Pair),
            MaximumPacketSize => ("maximum_packet_size", FourByte),
            WildcardSubscriptionAvailable => ("wildcard_subscription_available", Byte),
            SubscriptionIdentifierAvailable => ("subscription_identifier_available", Byte),
            SharedSubscriptionAvailable => ("shared_subscription_available", Byte),
        }
    }

    fn read(self, r: &mut Reader<'_>, encoding: Encoding) -> Result<Option<u32>> {
        use Encoding::*;
        let n = match encoding {
            Byte => match r.u8().map_err(invalid)? {
                n @ 0..=1 => u32::from(n),
                _ => return Err(bad("mqtt_property_value", "expected zero or one")),
            },
            TwoByte => u32::from(r.be16().map_err(invalid)?),
            FourByte => be32(r.take(4).map_err(invalid)?, 0),
            Variable => variable(r, invalid)? as u32,
            Utf8 => {
                if self == Self::ResponseTopic {
                    topic(r, false)?;
                } else {
                    utf8(r)?;
                }
                return Ok(None);
            }
            Binary => {
                string(r)?;
                return Ok(None);
            }
            Pair => {
                utf8(r)?;
                utf8(r)?;
                return Ok(None);
            }
        };
        if n == 0
            && matches!(
                self,
                Self::SubscriptionIdentifier
                    | Self::ReceiveMaximum
                    | Self::TopicAlias
                    | Self::MaximumPacketSize
            )
        {
            return Err(bad("mqtt_property_value", "expected nonzero integer"));
        }
        Ok(Some(n))
    }

    fn bit(self) -> u64 {
        1 << self as u8
    }
}

pub(super) fn decode(r: &mut Reader<'_>, mut d: Frame, context: Context) -> Result<Frame> {
    let at = r.position();
    let n = variable(r, invalid)?;
    let base = r.position();
    // This inner reader can never borrow from the payload or a sibling packet.
    let mut block = Reader::new(r.take(n).map_err(invalid)?);
    let mut entries = Vec::new();
    let mut seen = 0u64;
    while !block.is_empty() {
        if entries.len() >= MAX_PROPERTIES {
            return Err(over_bound("mqtt_properties", MAX_PROPERTIES));
        }
        let start = base + block.position();
        let id = variable(&mut block, invalid)?;
        let property = PropertyId::identify(id, context)?;
        let repeatable = property == PropertyId::UserProperty
            || property == PropertyId::SubscriptionIdentifier
                && matches!(context, Context::Publish { .. });
        if !repeatable && seen & property.bit() != 0 {
            return Err(bad(
                "mqtt_property_duplicate",
                "repeated singleton property",
            ));
        }
        seen |= property.bit();
        let (name, encoding) = property.descriptor();
        let value = property.read(&mut block, encoding)?;
        entries.push(Json::object([
            ("id", (id as u8).into()),
            ("name", name.into()),
            ("type", encoding.as_str().into()),
            ("start", Json::int(start)),
            ("end", Json::int(base + block.position())),
            ("value", Json::opt_int(value)),
        ]));
    }
    // Properties can arrive in either order. Check dependencies on the complete set.
    if (context == Context::Auth
        || context == Context::Connect && seen & PropertyId::AuthenticationData.bit() != 0)
        && seen & PropertyId::AuthenticationMethod.bit() == 0
    {
        return Err(bad("mqtt_property", "missing authentication method"));
    }
    if matches!(
        context,
        Context::Publish {
            empty_topic: true,
            ..
        }
    ) && seen & PropertyId::TopicAlias.bit() == 0
    {
        return Err(bad("mqtt_topic", "empty topic without topic alias"));
    }
    let (length, field) = if context == Context::Will {
        ("will_property_bytes", "mqtt_will_properties")
    } else {
        ("property_bytes", "mqtt_properties")
    };
    d = d.num(length, n as u64, at, r.position());
    add(&mut d, field, Json::array(entries), at, r.position());
    Ok(d)
}
