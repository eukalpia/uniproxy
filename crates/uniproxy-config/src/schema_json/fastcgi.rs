//! Схема приложений FastCGI, uwsgi и SCGI.

use serde_json::{Value, json};

use super::object;

fn set_param() -> Value {
    json!({
        "type": "array",
        "description": "Параметры, которые задаются или заменяют переменные CGI. Значение — строка в формате журнала.",
        "items": { "type": "object", "additionalProperties": false, "required": ["name", "value"], "properties": {
            "name": { "type": "string" },
            "value": { "type": "string" },
            "if": { "type": "string", "description": "Условие: ACL приложения или { выражение }." },
            "unless": { "type": "string", "description": "Условие: ACL приложения или { выражение }." }
        } }
    })
}

fn acls() -> Value {
    json!({ "type": "object", "additionalProperties": { "oneOf": [
        { "type": "string" }, { "type": "array", "items": { "type": "string" } }
    ] }, "description": "ACL только этого приложения: имя → условие в синтаксисе HAProxy." })
}

/// `uwsgi` или `scgi` маршрута, серверы которого названы с такой схемой.
pub(super) fn gateway_schema(uwsgi: bool) -> Value {
    let mut keys = json!({
        "mount": { "type": "string", "pattern": "^(/[^/]+)+$", "description": "Под каким путём стоит приложение (SCRIPT_NAME): /app. PATH_INFO — то, что после него." },
        "set_param": set_param(),
        "acls": acls()
    });
    if uwsgi {
        for key in ["modifier1", "modifier2"] {
            keys[key] = json!({ "type": "integer", "minimum": 0, "maximum": 255, "default": 0, "description": "Вид запроса uwsgi. 0 и 0 — WSGI." });
        }
    }
    let mut block = object(keys, &[]);
    block["description"] = json!(if uwsgi { "Приложение за серверами uwsgi://. Без ключа — значения по умолчанию." } else { "Приложение за серверами scgi://. Без ключа — значения по умолчанию." });
    block
}

/// Приложение FastCGI (HAProxy fcgi-app). docroot обязателен.
pub(super) fn app_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["docroot"],
        "properties": {
            "docroot": { "type": "string", "pattern": "^/", "description": "Корень документов на хосте приложения (DOCUMENT_ROOT). Обязателен." },
            "index": { "type": "string", "pattern": "^[^/]+$", "description": "Имя, которое дописывается к пути, оканчивающемуся на «/» (index.php)." },
            "path_info": { "type": "string", "description": "Регулярное выражение пути: группа 1 — имя скрипта, группа 2 — PATH_INFO (необязательна)." },
            "log_stderr": { "type": "boolean", "default": false, "description": "Строки STDERR приложения — в журнал." },
            "pass_header": {
                "type": "array",
                "description": "Заголовки, которые передаются, хотя по умолчанию скрыты (Authorization). Proxy не передаётся никогда.",
                "items": { "oneOf": [
                    { "type": "string" },
                    { "type": "object", "additionalProperties": false, "required": ["name"], "properties": {
                        "name": { "type": "string" },
                        "if": { "type": "string", "description": "Условие: ACL приложения или { выражение }." },
                        "unless": { "type": "string", "description": "Условие: ACL приложения или { выражение }." }
                    } }
                ] }
            },
            "set_param": set_param(),
            "acls": acls(),
            "keep_conn": { "type": "boolean", "default": true, "description": "Соединение с приложением остаётся для следующих запросов." }
        }
    })
}

/// `fastcgi_apps`: имя → приложение. Приложение объявляет docroot и то, что уходит в PARAMS.
pub(super) fn apps_schema() -> Value {
    json!({
        "type": "object",
        "description": "Приложения FastCGI (HAProxy fcgi-app): имя → приложение. Маршрут берёт его по имени: fastcgi: имя.",
        "additionalProperties": { "$ref": "#/$defs/fastcgiApp" }
    })
}
