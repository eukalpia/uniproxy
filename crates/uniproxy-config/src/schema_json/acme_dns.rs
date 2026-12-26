//! `dns_provider` and `tls.on_demand`.

use serde_json::{Value, json};

use super::object;

fn secret(desc: &str) -> Value {
    json!({ "type": "string", "pattern": "^(env|file):.+", "description": format!("{desc} env:ИМЯ или file:ПУТЬ.") })
}

/// One of the providers.
pub(super) fn provider() -> Value {
    let one = |name: &str, props: Value, required: &[&str]| object(json!({ name: object(props, required) }), &[name]);
    let ca = json!({ "type": "string", "minLength": 1, "description": "PEM с корнями, которым верить, вместо публичных." });
    json!({
        "description": "Кто пишет TXT-запись для dns-01 и убирает её: ровно один провайдер.",
        "anyOf": [
            one("cloudflare", json!({
                "token": secret("API Token с правами Zone:Read и DNS:Edit."),
                "zone_id": { "type": "string", "pattern": "^[0-9A-Fa-f]{32}$", "description": "Зона, если у токена нет права Zone:Read." }
            }), &["token"]),
            one("rfc2136", json!({
                "server": { "type": "string", "minLength": 2, "description": "IP или IP:порт сервера имён, который принимает обновления (RFC 2136). Порт по умолчанию 53." },
                "key": { "type": "string", "minLength": 1, "description": "Имя ключа TSIG." },
                "secret": secret("Ключ TSIG в base64."),
                "algorithm": { "enum": ["hmac-sha256", "hmac-sha384", "hmac-sha512"], "default": "hmac-sha256", "description": "Алгоритм ключа." },
                "zone": { "type": "string", "minLength": 1, "description": "Зона. Не задана — её называет сам сервер." }
            }), &["server", "key", "secret"]),
            one("acme_dns", json!({
                "url": { "type": "string", "pattern": "^https?://", "description": "Адрес acme-dns." },
                "accounts": secret("JSON по доменам: {\"example.com\": {\"username\", \"password\", \"subdomain\"}}; \"*\" — для остальных."),
                "ca": ca.clone()
            }), &["url", "accounts"]),
            one("webhook", json!({
                "url": { "type": "string", "pattern": "^https?://", "description": "Ваш сервис: POST <url>/present и <url>/cleanup с {\"fqdn\", \"value\"} (как httpreq в lego)." },
                "token": secret("Authorization: Bearer."),
                "user": { "type": "string", "minLength": 1, "description": "Имя для Authorization: Basic." },
                "password": secret("Пароль для Authorization: Basic."),
                "ca": ca
            }), &["url"])
        ]
    })
}

pub(super) fn on_demand() -> Value {
    let time = |desc: &str| json!({ "$ref": "#/$defs/duration", "description": desc });
    let mut v = object(
        json!({
            "ask": { "type": "string", "pattern": "^https?://", "description": "Ваш сервис: GET <ask>?domain=<имя>. Сертификат заказывается, только если он ответил 200." },
            "at_once": { "type": "integer", "minimum": 1, "maximum": 100, "default": 4, "description": "Сколько заказов идёт одновременно." },
            "per_hour": { "type": "integer", "minimum": 1, "maximum": 1_000_000, "default": 90, "description": "Сколько заказов на новые имена в час. Продления не считаются." },
            "names": { "type": "integer", "minimum": 1, "maximum": 1_000_000, "default": 10_000, "description": "Сколько таких сертификатов хранится." },
            "wait": time("Сколько рукопожатие ждёт сертификат. По умолчанию 30s."),
            "refused": time("Сколько помнится отказ ask. По умолчанию 1m."),
            "unused": time("Сертификат, который столько никто не просил, не продлевается. По умолчанию 720h.")
        }),
        &["ask"],
    );
    v["description"] = json!("Сертификаты по требованию для сайтов с tls: on_demand (on_demand_tls в Caddy).");
    v
}
