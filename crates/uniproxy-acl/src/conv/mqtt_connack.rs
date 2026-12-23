//! CONNACK packet, as HAProxy's `mqtt_parse_connack` reads it (MQTT 3.1.1 and 5.0).

use super::names::{num, text, Field, Value};
use super::props::{read_block, Block, Props};
use super::read::Reader;

pub struct Connack<'a> {
    /// 4 for MQTT 3.1.1, 5 for MQTT 5.0.
    pub version: u8,
    pub flags: u8,
    pub reason_code: u8,
    pub props: Props<'a>,
}

/// Parses the body of a CONNACK packet.
pub fn parse(body: &[u8]) -> Option<Connack<'_>> {
    // The packet does not say its version: MQTT 5.0 has more than two bytes.
    let version = if body.len() == 2 { 4 } else { 5 };
    let mut r = Reader::new(body);
    let flags = r.u8()?;
    if flags & 0xFE != 0 {
        return None;
    }
    let reason_code = r.u8()?;
    let mut props = Props::default();
    if version == 4 {
        if reason_code > 5 {
            return None;
        }
    } else {
        read_block(&mut r, Block::Connack, &mut props)?;
    }
    if !r.is_empty() {
        return None;
    }
    Some(Connack { version, flags, reason_code, props })
}

/// The value of a field of a CONNACK packet. Everything after the reason code needs MQTT 5.0.
pub fn value<'a>(a: &Connack<'a>, field: Field) -> Option<Value<'a>> {
    let v5 = a.version == 5;
    let p = &a.props;
    match field {
        Field::Flags => num(true, a.flags),
        Field::ReasonCode => num(true, a.reason_code),
        Field::ProtocolVersion => num(true, a.version),
        Field::SessionExpiryInterval => num(v5, p.session_expiry),
        Field::ReceiveMaximum => num(v5, p.receive_max),
        Field::MaximumQos => num(v5, p.max_qos),
        Field::RetainAvailable => num(v5, p.retain_available),
        Field::MaximumPacketSize => num(v5, p.max_packet_size),
        Field::AssignedClientIdentifier => text(v5, p.assigned_client_id),
        Field::TopicAliasMaximum => num(v5, p.topic_alias_max),
        Field::ReasonString => text(v5, p.reason_string),
        Field::WildcardSubscriptionAvailable => num(v5, p.wildcard_sub),
        Field::SubscriptionIdentifiersAvailable => num(v5, p.sub_ids_available),
        Field::SharedSubscriptionAvailable => num(v5, p.shared_sub),
        Field::ServerKeepalive => num(v5, p.server_keepalive),
        Field::ResponseInformation => text(v5, p.response_info),
        Field::ServerReference => text(v5, p.server_reference),
        Field::AuthenticationMethod => text(v5, p.auth_method),
        Field::AuthenticationData => text(v5, p.auth_data),
        _ => None,
    }
}
