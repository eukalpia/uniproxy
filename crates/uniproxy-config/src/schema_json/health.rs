//! Схема проверки здоровья бэкенда.

use serde_json::{Value, json};

pub(super) fn health_schema() -> Value {
    json!({
        "description": "off, имя проверки из раздела checks или блок. По умолчанию включено: every 5s, timeout 2s, rise 2, fall 3.",
        "anyOf": [
            { "enum": ["off"] },
            { "type": "string", "pattern": "^[^\\s]+$", "description": "Имя проверки из раздела checks." },
            {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "path": { "type": "string", "pattern": "^(/|\\*$)" },
                    "every": { "$ref": "#/$defs/duration" },
                    "timeout": { "$ref": "#/$defs/duration" },
                    "rise": { "type": "integer", "minimum": 1 },
                    "fall": { "type": "integer", "minimum": 1 },
                    "fastinter": { "$ref": "#/$defs/duration", "description": "Интервал, пока переход состояния не случился. По умолчанию как every." },
                    "downinter": { "$ref": "#/$defs/duration", "description": "Интервал, пока сервер DOWN. По умолчанию как every." },
                    "init_state": { "enum": ["up", "down", "fully-up", "fully-down"], "description": "Состояние до первой проверки. По умолчанию fully-up." },
                    "log_checks": { "type": "boolean", "description": "Писать сбои и восстановления проверок в лог (option log-health-checks)." },
                    "agent": { "$ref": "#/$defs/agent" },
                    "sni": { "type": "string", "description": "SNI и имя сертификата для проверки по TLS (check_sni)." },
                    "port": { "type": "integer", "minimum": 1, "maximum": 65535, "description": "Проверки идут на этот порт, а не на порт сервера (HAProxy port). Не наследует TLS и заголовок PROXY сервера." },
                    "addr": { "type": "string", "description": "Проверки идут на этот IP-адрес, а не на адрес сервера (HAProxy addr). Не наследует TLS и заголовок PROXY сервера." },
                    "tls": { "type": "boolean", "description": "Проверка по TLS (true, check-ssl) или открытым текстом (false, no-check-ssl). Без ключа: как трафик, если проверка идёт на адрес сервера." },
                    "send_proxy": { "type": "boolean", "description": "Заголовок PROXY в проверке (true, check-send-proxy) или без него (false). Без ключа: как трафик, если проверка идёт на адрес сервера." },
                    "socks4": { "type": "boolean", "description": "false — проверка мимо прокси SOCKS4, через который идёт трафик. Без ключа: как трафик (HAProxy check-via-socks4)." },
                    "observe": { "enum": ["layer4", "layer7"], "description": "Пассивная проверка по трафику (observe)." },
                    "error_limit": { "type": "integer", "minimum": 1, "description": "Ошибок подряд до действия on_error. По умолчанию 10." },
                    "on_error": { "enum": ["fastinter", "fail-check", "sudden-death", "mark-down"], "description": "Действие при пороге ошибок. По умолчанию fail-check." },
                    "type": { "enum": ["tcp", "http", "redis", "smtp", "mysql", "pgsql", "ldap", "ssl_hello", "grpc", "spop", "udp", "dns", "external"], "description": "Вид проверки. По умолчанию http у маршрута и tcp у TCP-listener. mysql и pgsql берут user; mysql берёт mysql; grpc — проверка grpc.health.v1 по HTTP/2 с service; spop — проверка агента SPOE (HELLO с healthcheck)." },
                    "dns": { "type": "string", "minLength": 1, "maxLength": 254, "description": "Запрос DNS по UDP об этом имени (вид dns): годится любой ответ на него." },
                    "external": {
                        "description": "Проверка программой (вид external, option external-check): сервер здоров, если она кончилась с кодом 0 за timeout. Нужно run.external_checks.",
                        "anyOf": [
                            { "type": "string", "minLength": 1, "description": "Путь от корня или имя программы. Без аргументов и без оболочки." },
                            super::object(json!({
                                "command": { "type": "string", "minLength": 1, "description": "Путь от корня или имя, которое ищется в path (external-check command)." },
                                "path": { "type": "string", "minLength": 1, "description": "PATH программы (external-check path). По умолчанию /usr/bin:/bin." }
                            }), &["command"])
                        ]
                    },
                    "udp": super::object(json!({
                        "send": { "type": "string", "description": "Датаграмма проверки: текст с \\r, \\n, \\t, \\xHH." },
                        "send_binary": { "type": "string", "description": "То же в hex." },
                        "begins": { "type": "string", "description": "С чего начинается ответ. Без begins и contains годится любой." },
                        "begins_binary": { "type": "string", "description": "То же в hex." },
                        "contains": { "type": "string", "description": "Что есть в ответе." },
                        "contains_binary": { "type": "string", "description": "То же в hex." }
                    }), &[]),
                    "service": { "type": "string", "maxLength": 127, "description": "Имя сервиса для grpc (пусто: весь сервер)." },
                    "h2": { "type": "boolean", "description": "HTTP-проверка по HTTP/2 (h2c, или h2 по ALPN с TLS)." },
                    "user": { "type": "string", "minLength": 1, "description": "Пользователь для mysql (необязательно; без него только приветствие) и pgsql (обязательно)." },
                    "mysql": { "enum": ["post41", "pre41"], "description": "Форма входа MySQL, только вместе с user. По умолчанию post41." },
                    "expect": { "type": "array", "items": { "type": "object", "minProperties": 1, "maxProperties": 5 }, "description": "Правила: status, rstatus, string, rstring, header (name и value; name_beg, name_end, name_sub, name_reg и так же value_… сравнивают иначе; whole: true берёт строку целиком, без деления по запятым); ключ с \"!\" инвертирует. Необязательно: comment (текст к причине сбоя), min_recv (судить, когда пришло столько байт), on_match: drain и on_mismatch: drain (сервер не сбоит, но новых клиентов не получает)." },
                    "disable_on_404": { "type": "boolean", "description": "404 переводит сервер в drain, а не в DOWN." },
                    "method": { "type": "string", "pattern": "^[A-Z]+$", "description": "HTTP-метод проверки. По умолчанию GET." },
                    "host": { "type": "string", "description": "Заголовок Host проверки, log-format." },
                    "headers": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Дополнительные заголовки запроса проверки." },
                    "tcp": { "type": "array", "minItems": 1, "items": { "type": "object", "minProperties": 1, "maxProperties": 2 }, "description": "Шаги tcp-check: send, send_binary, send_fmt, send_binary_fmt (рядом может стоять comment), expect (string, rstring или binary; \"!\" инвертирует; необязательно comment, min_recv, on_match, on_mismatch), set_var, unset_var." },
                    "path_fmt": { "type": "string", "description": "Путь запроса как формат (uri-lf). Вместо path." },
                    "body": { "type": "string", "description": "Тело запроса проверки как текст." },
                    "body_fmt": { "type": "string", "description": "Тело запроса как формат (body-lf)." },
                    "send_state": { "type": "boolean", "description": "Заголовок X-Haproxy-Server-State с состоянием сервера (http-check send-state)." },
                    "version": { "enum": ["HTTP/1.0", "HTTP/1.1"], "description": "Версия HTTP в строке запроса проверки (option httpchk ... <версия>, http-check send ver). Без ключа: HTTP/1.1." },
                    "vars": { "type": "array", "items": { "type": "object", "minProperties": 1, "maxProperties": 1 }, "description": "set_var и unset_var до запроса, по порядку." },
                    "send_comment": { "type": "string", "description": "Текст к причине сбоя, если запрос не отправить (http-check send comment)." },
                    "alpn": { "type": "string", "minLength": 1, "description": "Протоколы в ALPN проверки по TLS, через запятую (check-alpn). HTTP-проверка идёт по HTTP/2, если сервер выбрал h2." },
                    "port_expr": { "type": "string", "minLength": 1, "description": "Порт как выражение, например var(check.port) (connect port <expr>). Вместо port." },
                    "reuse": { "type": "boolean", "default": false, "description": "HTTP-проверка не закрывает соединение и пользуется им в следующий раз (check-reuse-pool)." },
                    "comment": { "type": "string", "description": "Текст первого соединения в причине сбоя проверки (comment у http-check connect или tcp-check connect)." },
                    "then": { "type": "array", "minItems": 1, "items": { "$ref": "#/$defs/checkLink" }, "description": "Следующие соединения проверки по порядку (tcp-check connect). Каждое — блок connect и ключи запроса или шаги tcp того же вида." }
                }
            }
        ]
    })
}

/// One item of `health.then`: `connect` and the probe keys of the check (see `health_links.rs`).
pub(super) fn check_link_schema() -> Value {
    let health = health_schema();
    let all = &health["anyOf"][2]["properties"];
    let mut props = serde_json::Map::new();
    for key in ["path", "path_fmt", "method", "host", "headers", "expect", "disable_on_404", "body", "body_fmt", "vars", "send_state", "h2", "tcp", "version", "send_comment"] {
        if let Some(schema) = all.get(key) {
            props.insert(key.to_string(), schema.clone());
        }
    }
    props.insert(
        "connect".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "description": "Соединение (tcp-check connect). Пустой блок — соединение с параметрами по умолчанию.",
            "properties": {
                "default": { "type": "boolean", "description": "Параметры самой проверки. Без других ключей connect." },
                "port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                "port_expr": { "type": "string", "minLength": 1, "description": "Порт как выражение. Вместо port." },
                "addr": { "type": "string", "description": "IP-адрес этого соединения." },
                "ssl": { "type": "boolean", "description": "TLS на этом соединении." },
                "sni": { "type": "string", "description": "SNI для TLS этого соединения." },
                "alpn": { "type": "string", "minLength": 1, "description": "Протоколы в ALPN этого соединения, через запятую. Только с ssl: true." },
                "send_proxy": { "type": "boolean", "description": "Заголовок PROXY на этом соединении." },
                "socks4": { "type": "boolean", "description": "false — это соединение мимо прокси SOCKS4 трафика." },
                "comment": { "type": "string", "description": "Текст к причине сбоя этого соединения." }
            }
        }),
    );
    json!({
        "type": "object",
        "additionalProperties": false,
        "description": "Одно следующее соединение проверки: connect и ключи запроса (path, expect, ...) или шаги tcp.",
        "properties": props
    })
}

/// The agent of a check: `agent-port`, `agent-inter`, `agent-send` and `agent-addr`.
pub(super) fn agent_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["port"],
        "properties": {
            "addr": { "type": "string", "description": "Адрес агента (agent-addr). По умолчанию адрес сервера." },
            "port": { "type": "integer", "minimum": 1, "maximum": 65535 },
            "inter": { "$ref": "#/$defs/duration", "description": "По умолчанию 2s." },
            "send": { "type": "string" }
        }
    })
}

/// `to[].check`.
pub(super) fn server_check_schema() -> Value {
    json!({
        "description": "Что в проверках этого сервера иначе, чем в health. off: сервер не проверяется и считается живым. Имя: проверка из раздела checks вместо проверки маршрута.",
        "anyOf": [
            { "enum": ["off"] },
            { "type": "string", "pattern": "^[^\\s]+$", "description": "Имя проверки из раздела checks." },
            {
                "type": "object",
                "minProperties": 1,
                "additionalProperties": false,
                "properties": {
                    "use": { "type": "string", "pattern": "^[^\\s]+$", "description": "Имя проверки из раздела checks, которую уточняют поля ниже (у HAProxy: healthcheck NAME в строке server)." },
                    "observe": { "enum": ["off", "layer4"], "description": "Пассивная проверка этого сервера (layer4); off — не наблюдать. Layer7 задаётся у маршрута." },
                    "error_limit": { "type": "integer", "minimum": 1, "description": "Ошибок подряд до действия on_error этого сервера." },
                    "on_error": { "enum": ["fastinter", "fail-check", "sudden-death", "mark-down"], "description": "Действие при пороге ошибок этого сервера." },
                    "init_state": { "enum": ["up", "down", "fully-up", "fully-down"], "description": "Состояние этого сервера до первой проверки." },
                    "agent": { "anyOf": [{ "enum": ["off"] }, { "$ref": "#/$defs/agent" }], "description": "Проверка агентом этого сервера; off — без агента (no-agent-check)." },
                    "port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                    "addr": { "type": "string" },
                    "h2": { "type": "boolean", "description": "HTTP-проверка по HTTP/2 (h2c, или h2 по ALPN с TLS)." },
                    "tls": { "type": "boolean" },
                    "send_proxy": { "type": "boolean" },
                    "socks4": { "type": "boolean" },
                    "alpn": { "type": "string", "minLength": 1 },
                    "reuse": { "type": "boolean" },
                    "sni": { "type": "string" },
                    "every": { "$ref": "#/$defs/duration" },
                    "timeout": { "$ref": "#/$defs/duration" },
                    "fastinter": { "$ref": "#/$defs/duration" },
                    "downinter": { "$ref": "#/$defs/duration" },
                    "rise": { "type": "integer", "minimum": 1 },
                    "fall": { "type": "integer", "minimum": 1 }
                }
            }
        ]
    })
}
