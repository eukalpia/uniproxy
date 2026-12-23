//! Property blocks of MQTT 5.0 (CONNECT, its Will Properties and CONNACK), as HAProxy's
//! `mqtt_parse_connect` and `mqtt_parse_connack` read them.

use super::read::Reader;

const PAYLOAD_FORMAT_INDICATOR: u8 = 0x01;
const MESSAGE_EXPIRY_INTERVAL: u8 = 0x02;
const CONTENT_TYPE: u8 = 0x03;
const RESPONSE_TOPIC: u8 = 0x08;
const CORRELATION_DATA: u8 = 0x09;
const SESSION_EXPIRY_INTERVAL: u8 = 0x11;
const ASSIGNED_CLIENT_IDENTIFIER: u8 = 0x12;
const SERVER_KEEPALIVE: u8 = 0x13;
const AUTHENTICATION_METHOD: u8 = 0x15;
const AUTHENTICATION_DATA: u8 = 0x16;
const REQUEST_PROBLEM_INFORMATION: u8 = 0x17;
const WILL_DELAY_INTERVAL: u8 = 0x18;
const REQUEST_RESPONSE_INFORMATION: u8 = 0x19;
const RESPONSE_INFORMATION: u8 = 0x1A;
const SERVER_REFERENCE: u8 = 0x1C;
const REASON_STRING: u8 = 0x1F;
const RECEIVE_MAXIMUM: u8 = 0x21;
const TOPIC_ALIAS_MAXIMUM: u8 = 0x22;
const MAXIMUM_QOS: u8 = 0x24;
const RETAIN_AVAILABLE: u8 = 0x25;
const USER_PROPERTIES: u8 = 0x26;
const MAXIMUM_PACKET_SIZE: u8 = 0x27;
const WILDCARD_SUBSCRIPTION_AVAILABLE: u8 = 0x28;
const SUBSCRIPTION_IDENTIFIERS_AVAILABLE: u8 = 0x29;
const SHARED_SUBSCRIPTION_AVAILABLE: u8 = 0x2A;

/// Which block is read. Each block takes its own set of property IDs.
#[derive(Clone, Copy)]
pub enum Block {
    Connect,
    Will,
    Connack,
}

impl Block {
    fn allows(self, id: u8) -> bool {
        match self {
            Block::Connect => matches!(
                id,
                SESSION_EXPIRY_INTERVAL
                    | RECEIVE_MAXIMUM
                    | MAXIMUM_PACKET_SIZE
                    | TOPIC_ALIAS_MAXIMUM
                    | REQUEST_RESPONSE_INFORMATION
                    | REQUEST_PROBLEM_INFORMATION
                    | USER_PROPERTIES
                    | AUTHENTICATION_METHOD
                    | AUTHENTICATION_DATA
            ),
            Block::Will => matches!(
                id,
                WILL_DELAY_INTERVAL
                    | PAYLOAD_FORMAT_INDICATOR
                    | MESSAGE_EXPIRY_INTERVAL
                    | CONTENT_TYPE
                    | RESPONSE_TOPIC
                    | CORRELATION_DATA
                    | USER_PROPERTIES
            ),
            Block::Connack => matches!(
                id,
                SESSION_EXPIRY_INTERVAL
                    | RECEIVE_MAXIMUM
                    | MAXIMUM_QOS
                    | RETAIN_AVAILABLE
                    | MAXIMUM_PACKET_SIZE
                    | ASSIGNED_CLIENT_IDENTIFIER
                    | TOPIC_ALIAS_MAXIMUM
                    | REASON_STRING
                    | WILDCARD_SUBSCRIPTION_AVAILABLE
                    | SUBSCRIPTION_IDENTIFIERS_AVAILABLE
                    | SHARED_SUBSCRIPTION_AVAILABLE
                    | SERVER_KEEPALIVE
                    | RESPONSE_INFORMATION
                    | SERVER_REFERENCE
                    | USER_PROPERTIES
                    | AUTHENTICATION_METHOD
                    | AUTHENTICATION_DATA
            ),
        }
    }
}

/// The property values of the packet. A value the packet did not have stays zero or empty,
/// as in HAProxy. Each block sets only its own fields.
#[derive(Default)]
pub struct Props<'a> {
    pub session_expiry: u32,
    pub receive_max: u16,
    pub max_packet_size: u32,
    pub topic_alias_max: u16,
    pub request_response: u8,
    pub request_problem: u8,
    pub auth_method: &'a [u8],
    pub auth_data: &'a [u8],
    pub delay_interval: u32,
    pub payload_format: u8,
    pub message_expiry: u32,
    pub content_type: &'a [u8],
    pub response_topic: &'a [u8],
    pub correlation_data: &'a [u8],
    pub max_qos: u8,
    pub retain_available: u8,
    pub wildcard_sub: u8,
    pub sub_ids_available: u8,
    pub shared_sub: u8,
    pub server_keepalive: u16,
    pub assigned_client_id: &'a [u8],
    pub reason_string: &'a [u8],
    pub response_info: &'a [u8],
    pub server_reference: &'a [u8],
}

/// Reads a Property Length and the properties it covers. The properties are read only inside
/// that length.
pub fn read_block<'a>(r: &mut Reader<'a>, block: Block, props: &mut Props<'a>) -> Option<()> {
    let plen = usize::try_from(r.varint()?).ok()?;
    let mut body = Reader::new(r.take(plen)?);
    let mut seen = 0u64;
    while !body.is_empty() {
        let id = body.u8()?;
        if !block.allows(id) {
            return None;
        }
        // A user property may repeat; every other property may not.
        if id != USER_PROPERTIES {
            let bit = 1u64.checked_shl(u32::from(id))?;
            if seen & bit != 0 {
                return None;
            }
            seen |= bit;
        }
        read_value(id, &mut body, props)?;
    }
    Some(())
}

/// Reads the value of one property, and checks it. The user property is read and not kept: it
/// cannot be captured.
fn read_value<'a>(id: u8, body: &mut Reader<'a>, p: &mut Props<'a>) -> Option<()> {
    match id {
        SESSION_EXPIRY_INTERVAL => p.session_expiry = body.u32()?,
        RECEIVE_MAXIMUM => p.receive_max = body.u16().filter(|&v| v != 0)?,
        MAXIMUM_PACKET_SIZE => p.max_packet_size = body.u32().filter(|&v| v != 0)?,
        TOPIC_ALIAS_MAXIMUM => p.topic_alias_max = body.u16()?,
        REQUEST_RESPONSE_INFORMATION => p.request_response = body.u8().filter(|&v| v <= 1)?,
        REQUEST_PROBLEM_INFORMATION => p.request_problem = body.u8().filter(|&v| v <= 1)?,
        USER_PROPERTIES => {
            body.string()?;
            body.string()?;
        }
        AUTHENTICATION_METHOD => p.auth_method = body.string()?,
        AUTHENTICATION_DATA => p.auth_data = body.string()?,
        WILL_DELAY_INTERVAL => p.delay_interval = body.u32()?,
        PAYLOAD_FORMAT_INDICATOR => p.payload_format = body.u8().filter(|&v| v <= 1)?,
        MESSAGE_EXPIRY_INTERVAL => p.message_expiry = body.u32()?,
        CONTENT_TYPE => p.content_type = body.string()?,
        RESPONSE_TOPIC => p.response_topic = body.string()?,
        CORRELATION_DATA => p.correlation_data = body.string()?,
        MAXIMUM_QOS => p.max_qos = body.u8().filter(|&v| v <= 1)?,
        RETAIN_AVAILABLE => p.retain_available = body.u8().filter(|&v| v <= 1)?,
        WILDCARD_SUBSCRIPTION_AVAILABLE => p.wildcard_sub = body.u8().filter(|&v| v <= 1)?,
        SUBSCRIPTION_IDENTIFIERS_AVAILABLE => p.sub_ids_available = body.u8().filter(|&v| v <= 1)?,
        SHARED_SUBSCRIPTION_AVAILABLE => p.shared_sub = body.u8().filter(|&v| v <= 1)?,
        SERVER_KEEPALIVE => p.server_keepalive = body.u16()?,
        ASSIGNED_CLIENT_IDENTIFIER => {
            let v = body.string()?;
            if v.is_empty() {
                return None;
            }
            p.assigned_client_id = v;
        }
        REASON_STRING => p.reason_string = body.string()?,
        RESPONSE_INFORMATION => p.response_info = body.string()?,
        SERVER_REFERENCE => p.server_reference = body.string()?,
        _ => return None,
    }
    Some(())
}
