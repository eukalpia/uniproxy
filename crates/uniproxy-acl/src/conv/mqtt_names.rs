//! Packet types, field names and the fields each packet type can give (HAProxy's `mqtt_typeid`,
//! `mqtt_fields_string` and `mqtt_fields_per_packet`). HAProxy knows the fields of the other packets
//! too, but never finds a value there: to ask for one is a mistake here.

use self::Field::*;

pub const CONNECT: u8 = 1;
pub const CONNACK: u8 = 2;
pub const PUBLISH: u8 = 3;

/// A field that `mqtt_field_value` can name. Each has one name in [`FIELD_NAMES`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Flags,
    ReasonCode,
    ProtocolName,
    ProtocolVersion,
    ClientIdentifier,
    WillTopic,
    WillPayload,
    Username,
    Password,
    Keepalive,
    PayloadFormatIndicator,
    MessageExpiryInterval,
    ContentType,
    ResponseTopic,
    CorrelationData,
    SubscriptionIdentifier,
    SessionExpiryInterval,
    AssignedClientIdentifier,
    ServerKeepalive,
    AuthenticationMethod,
    AuthenticationData,
    RequestProblemInformation,
    DelayInterval,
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
    SubscriptionIdentifiersAvailable,
    SharedSubscriptionAvailable,
}

/// Field names, lower case. A property ID is its decimal number.
pub static FIELD_NAMES: &[(&str, Field)] = &[
    ("flags", Flags),
    ("reason_code", ReasonCode),
    ("protocol_name", ProtocolName),
    ("protocol_version", ProtocolVersion),
    ("client_identifier", ClientIdentifier),
    ("will_topic", WillTopic),
    ("will_payload", WillPayload),
    ("username", Username),
    ("password", Password),
    ("keepalive", Keepalive),
    ("1", PayloadFormatIndicator),
    ("2", MessageExpiryInterval),
    ("3", ContentType),
    ("8", ResponseTopic),
    ("9", CorrelationData),
    ("11", SubscriptionIdentifier),
    ("17", SessionExpiryInterval),
    ("18", AssignedClientIdentifier),
    ("19", ServerKeepalive),
    ("21", AuthenticationMethod),
    ("22", AuthenticationData),
    ("23", RequestProblemInformation),
    ("24", DelayInterval),
    ("25", RequestResponseInformation),
    ("26", ResponseInformation),
    ("28", ServerReference),
    ("31", ReasonString),
    ("33", ReceiveMaximum),
    ("34", TopicAliasMaximum),
    ("35", TopicAlias),
    ("36", MaximumQos),
    ("37", RetainAvailable),
    ("38", UserProperty),
    ("39", MaximumPacketSize),
    ("40", WildcardSubscriptionAvailable),
    ("41", SubscriptionIdentifiersAvailable),
    ("42", SharedSubscriptionAvailable),
];

/// The packets whose fields are read, by name in any case or by number.
pub fn type_id(text: &str) -> Option<u8> {
    match text {
        "1" => Some(CONNECT),
        "2" => Some(CONNACK),
        _ if text.eq_ignore_ascii_case("CONNECT") => Some(CONNECT),
        _ if text.eq_ignore_ascii_case("CONNACK") => Some(CONNACK),
        _ => None,
    }
}

/// The code of a field name (its index in [`FIELD_NAMES`]), without case.
pub fn field_code(name: &[u8]) -> Option<u8> {
    let i = FIELD_NAMES.iter().position(|(n, _)| n.as_bytes().eq_ignore_ascii_case(name))?;
    u8::try_from(i).ok()
}

pub fn field_at(code: u8) -> Option<Field> {
    FIELD_NAMES.get(usize::from(code)).map(|(_, f)| *f)
}

const CONNECT_FIELDS: &[Field] = &[
    ProtocolName,
    ProtocolVersion,
    Flags,
    Keepalive,
    SessionExpiryInterval,
    ReceiveMaximum,
    MaximumPacketSize,
    TopicAliasMaximum,
    RequestResponseInformation,
    RequestProblemInformation,
    UserProperty,
    AuthenticationMethod,
    AuthenticationData,
    ClientIdentifier,
    DelayInterval,
    PayloadFormatIndicator,
    MessageExpiryInterval,
    ContentType,
    ResponseTopic,
    CorrelationData,
    WillTopic,
    WillPayload,
    Username,
    Password,
];

const CONNACK_FIELDS: &[Field] = &[
    Flags,
    ProtocolVersion,
    ReasonCode,
    SessionExpiryInterval,
    ReceiveMaximum,
    MaximumQos,
    RetainAvailable,
    MaximumPacketSize,
    AssignedClientIdentifier,
    TopicAliasMaximum,
    ReasonString,
    WildcardSubscriptionAvailable,
    SubscriptionIdentifiersAvailable,
    SharedSubscriptionAvailable,
    ServerKeepalive,
    ResponseInformation,
    ServerReference,
    UserProperty,
    AuthenticationMethod,
    AuthenticationData,
];

pub fn type_allows(ptype: u8, field: Field) -> bool {
    let fields = if ptype == CONNECT { CONNECT_FIELDS } else { CONNACK_FIELDS };
    fields.contains(&field)
}

/// A value of a field: a number, written in decimal, or the bytes of a string.
pub enum Value<'a> {
    Num(u64),
    Text(&'a [u8]),
}

/// A number, when `ok` holds. A number is given even when the packet did not have it (`0`).
pub fn num<'a>(ok: bool, n: impl Into<u64>) -> Option<Value<'a>> {
    ok.then_some(Value::Num(n.into()))
}

/// A string, when `ok` holds and it is not empty.
pub fn text<'a>(ok: bool, bytes: &'a [u8]) -> Option<Value<'a>> {
    (ok && !bytes.is_empty()).then_some(Value::Text(bytes))
}
