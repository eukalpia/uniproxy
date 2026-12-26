//! Схема `tracing`.

use serde_json::{Value, json};

use super::object;

const SAMPLE: &str = "Доля записываемых трасс: always (по умолчанию), off или число от 0 до 1.";

fn sample() -> Value {
    json!({ "anyOf": [{ "enum": ["always", "off"] }, { "type": "number", "minimum": 0, "maximum": 1 }], "description": SAMPLE })
}

/// The top-level block.
pub(super) fn tracing_schema() -> Value {
    let mut block = object(
        json!({
            "endpoint": { "type": "string", "pattern": "^https?://[!-~]+$", "description": "Адрес коллектора OTLP/HTTP, например http://127.0.0.1:4318/v1/traces. Без пути — /v1/traces." },
            "service": { "type": "string", "minLength": 1, "maxLength": 4096, "default": "uniproxy", "description": "service.name." },
            "sample": sample(),
            "headers": { "type": "object", "maxProperties": 64, "additionalProperties": { "type": "string" }, "description": "Заголовки запросов к коллектору; значение или env:ИМЯ." },
            "attributes": { "type": "object", "maxProperties": 64, "additionalProperties": { "type": "string", "minLength": 1 }, "description": "Атрибуты ресурса, например deployment.environment: prod." },
            "trust_parent": { "enum": ["trusted", "always", "never"], "default": "trusted", "description": "Кому верить в traceparent: trusted — от trusted_proxies всё, от остальных только id трассы; always — всем всё; never — никому." },
            "ca": { "type": "string", "minLength": 1, "description": "PEM с корнями для https вместо общеизвестных." },
            "queue": { "type": "integer", "minimum": 16, "maximum": 1000000, "default": 32768, "description": "Сколько спанов может ждать отправки; лишние отбрасываются и считаются." },
            "timeout": { "$ref": "#/$defs/duration" }
        }),
        &["endpoint"],
    );
    block["description"] = json!("Распределённая трассировка OpenTelemetry.");
    block
}

/// `tracing` of a site or of a route.
pub(super) fn trace_use_schema() -> Value {
    let mut block = object(json!({ "sample": sample() }), &["sample"]);
    block["description"] = json!("off — не трассировать (заголовки клиента идут как есть) или своя доля.");
    json!({ "anyOf": [{ "enum": ["off"] }, block] })
}
