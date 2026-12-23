//! CONNECT packet, as HAProxy's `mqtt_parse_connect` reads it (MQTT 3.1, 3.1.1 and 5.0).

use super::names::{num, text, Field, Value};
use super::props::{read_block, Block, Props};
use super::read::Reader;

const FL_RESERVED: u8 = 0x01;
const FL_WILL: u8 = 0x04;
const FL_WILL_QOS: u8 = 0x18;
const FL_WILL_RETAIN: u8 = 0x20;
const FL_PASSWORD: u8 = 0x40;
const FL_USERNAME: u8 = 0x80;

pub struct Connect<'a> {
    pub protocol_name: &'a [u8],
    pub version: u8,
    pub flags: u8,
    pub keepalive: u16,
    pub props: Props<'a>,
    pub client_id: &'a [u8],
    pub will_topic: &'a [u8],
    pub will_payload: &'a [u8],
    pub username: &'a [u8],
    pub password: &'a [u8],
}

/// Parses the body of a CONNECT packet.
pub fn parse(body: &[u8]) -> Option<Connect<'_>> {
    let mut r = Reader::new(body);
    let protocol_name = r.string()?;
    if !(protocol_name.eq_ignore_ascii_case(b"MQTT") || protocol_name.eq_ignore_ascii_case(b"MQIsdp")) {
        return None;
    }
    let version = r.u8()?;
    if !matches!(version, 3..=5) {
        return None;
    }
    let flags = r.u8()?;
    if flags & FL_RESERVED != 0 {
        return None;
    }
    let will = flags & FL_WILL != 0;
    if !will && flags & (FL_WILL_QOS | FL_WILL_RETAIN) != 0 {
        return None;
    }
    if flags & FL_WILL_QOS == FL_WILL_QOS {
        return None;
    }
    // In MQTT 3.1.1 a password needs a user name.
    if version == 4 && flags & (FL_USERNAME | FL_PASSWORD) == FL_PASSWORD {
        return None;
    }
    let keepalive = r.u16()?;
    let mut props = Props::default();
    if version == 5 {
        read_block(&mut r, Block::Connect, &mut props)?;
        if props.auth_method.is_empty() && !props.auth_data.is_empty() {
            return None;
        }
    }
    let client_id = r.string()?;
    if version == 5 && will {
        read_block(&mut r, Block::Will, &mut props)?;
    }
    let mut will_topic: &[u8] = &[];
    let mut will_payload: &[u8] = &[];
    if will {
        will_topic = r.string()?;
        will_payload = r.string()?;
    }
    let username: &[u8] = if flags & FL_USERNAME != 0 { r.string()? } else { &[] };
    let password: &[u8] = if flags & FL_PASSWORD != 0 { r.string()? } else { &[] };
    if !r.is_empty() {
        return None;
    }
    Some(Connect {
        protocol_name,
        version,
        flags,
        keepalive,
        props,
        client_id,
        will_topic,
        will_payload,
        username,
        password,
    })
}

/// The value of a field of a CONNECT packet. The Will fields need MQTT 5.0 and a Will flag.
pub fn value<'a>(c: &Connect<'a>, field: Field) -> Option<Value<'a>> {
    let v5 = c.version == 5;
    let will5 = v5 && c.flags & FL_WILL != 0;
    let p = &c.props;
    match field {
        Field::Flags => num(true, c.flags),
        Field::ProtocolName => text(true, c.protocol_name),
        Field::ProtocolVersion => num(true, c.version),
        Field::Keepalive => num(true, c.keepalive),
        Field::ClientIdentifier => text(true, c.client_id),
        Field::WillTopic => text(true, c.will_topic),
        Field::WillPayload => text(true, c.will_payload),
        Field::Username => text(true, c.username),
        Field::Password => text(true, c.password),
        Field::PayloadFormatIndicator => num(will5, p.payload_format),
        Field::MessageExpiryInterval => num(will5, p.message_expiry),
        Field::ContentType => text(will5, p.content_type),
        Field::ResponseTopic => text(will5, p.response_topic),
        Field::CorrelationData => text(will5, p.correlation_data),
        Field::DelayInterval => num(will5, p.delay_interval),
        Field::SessionExpiryInterval => num(v5, p.session_expiry),
        Field::AuthenticationMethod => text(v5, p.auth_method),
        Field::AuthenticationData => text(v5, p.auth_data),
        Field::RequestProblemInformation => num(v5, p.request_problem),
        Field::RequestResponseInformation => num(v5, p.request_response),
        Field::ReceiveMaximum => num(v5, p.receive_max),
        Field::TopicAliasMaximum => num(v5, p.topic_alias_max),
        Field::MaximumPacketSize => num(v5, p.max_packet_size),
        _ => None,
    }
}
