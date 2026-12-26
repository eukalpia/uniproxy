//! Схема `ssi`.

use serde_json::{Value, json};

use super::object;

/// `ssi` of a site or of a route.
pub(super) fn ssi_schema() -> Value {
    let block = object(
        json!({
            "types": { "type": "array", "minItems": 1, "items": { "type": "string", "pattern": "^[!-.0-:<-~]+/[!-.0-:<-~]+$" }, "description": "Типы содержимого. По умолчанию [text/html]." },
            "silent": { "type": "boolean", "default": false, "description": "Команда с ошибкой не оставляет в странице ничего." },
            "max_includes": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 100, "description": "Сколько вставок может быть в одном ответе, вместе с вложенными." },
            "max_size": { "$ref": "#/$defs/size", "description": "Наибольшая вставка, до 16m. По умолчанию 1m." },
            "timeout": { "$ref": "#/$defs/duration", "description": "Сколько могут занять все вставки одного ответа. По умолчанию 10s." }
        }),
        &[],
    );
    json!({ "description": "Команды SSI в страницах: <!--#include virtual=\"/menu.html\" -->, echo, set, if.", "anyOf": [{ "enum": ["on", "off"] }, block] })
}
