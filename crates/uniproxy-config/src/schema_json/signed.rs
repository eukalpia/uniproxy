//! Схема `signed`.

use serde_json::{Value, json};

use super::object;

/// `signed` of a site or of a route.
pub(super) fn signed_schema() -> Value {
    let name = "^[A-Za-z0-9_.-]{1,64}$";
    let key = json!({ "type": "string", "minLength": 1, "maxLength": 1024, "description": "Ключ, env:ИМЯ или file:путь. Для HMAC не короче 16 символов." });
    let mut block = object(
        json!({
            "keys": { "description": "Ключ или список до 8 ключей: годится подпись любого из них.", "anyOf": [key, { "type": "array", "minItems": 1, "maxItems": 8, "items": key }] },
            "place": { "enum": ["query", "cookie", "path"], "default": "query", "description": "Где подпись: в параметре запроса, в cookie или сегментом пути." },
            "name": { "type": "string", "pattern": name, "default": "sign", "description": "Имя параметра или cookie." },
            "prefix": { "type": "integer", "minimum": 1, "maximum": 16, "description": "Подписан не весь адрес, а столько его первых сегментов: одна подпись на каталог." },
            "client": { "type": "boolean", "default": false, "description": "Подписан и адрес клиента: по чужому адресу ссылка не откроется." },
            "md5": { "type": "string", "maxLength": 1024, "pattern": "\\{key\\}", "description": "Ссылки nginx (secure_link_md5): текст, от которого берётся MD5, например \"{expires}{uri}{client} {key}\"." },
            "args": { "type": "array", "minItems": 2, "maxItems": 2, "items": { "type": "string", "pattern": name }, "description": "С md5: имена параметров подписи и срока. По умолчанию [md5, expires]." }
        }),
        &["keys"],
    );
    block["allOf"] = json!([
        { "not": { "required": ["args"], "not": { "required": ["md5"] } } },
        { "not": { "required": ["md5"], "anyOf": [{ "required": ["place"] }, { "required": ["name"] }, { "required": ["prefix"] }, { "required": ["client"] }] } }
    ]);
    json!({ "description": "Пропускать только подписанные ссылки, срок которых не вышел.", "anyOf": [{ "enum": ["off"] }, block] })
}
