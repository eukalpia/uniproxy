//! `vrrp`: адреса, которые делят несколько машин.

use serde_json::{Value, json};

use super::object;

pub(super) fn vrrp_schema() -> Value {
    json!({
        "type": "object",
        "maxProperties": 255,
        "description": "Общие адреса нескольких машин (VRRP версии 3, RFC 9568): когда машина с адресами умирает, их забирает другая. Только Linux.",
        "additionalProperties": object(json!({
            "interface": { "type": "string", "minLength": 1, "maxLength": 15, "description": "Интерфейс, на котором будут адреса и на котором машины слышат друг друга." },
            "id": { "type": "integer", "minimum": 1, "maximum": 255, "description": "Номер, одинаковый у всех машин секции (virtual_router_id в keepalived)." },
            "priority": { "type": "integer", "minimum": 1, "maximum": 255, "default": 100, "description": "У кого больше, у того и адреса. 255 — забирает их сразу и всегда." },
            "addresses": { "type": "array", "minItems": 1, "maxItems": 64, "items": { "type": "string", "minLength": 1 }, "description": "Общие адреса с длиной префикса: 10.0.0.100/24. Все одного вида, IPv4 или IPv6. В системе их настраивать не нужно." },
            "every": { "$ref": "#/$defs/duration", "description": "Как часто машина с адресами говорит, что она жива: от 10ms до 40950ms, шаг 10ms. По умолчанию 1s." },
            "preempt": { "type": "boolean", "default": true, "description": "Забирать адреса у машины с меньшим priority." },
            "preempt_delay": { "$ref": "#/$defs/duration", "description": "Сколько ждать, прежде чем забрать их у неё. По умолчанию сразу." },
            "peers": { "type": "array", "minItems": 1, "maxItems": 32, "items": { "type": "string", "minLength": 1 }, "description": "Собственные адреса других машин, если в сети нет multicast. По умолчанию — всем в сети." },
            "down_after": { "$ref": "#/$defs/duration", "description": "Сколько может не быть рабочего процесса, прежде чем адреса отдаются. По умолчанию 3s." }
        }), &["interface", "id", "addresses"])
    })
}
