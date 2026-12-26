//! Схема сайтов: `sites`, маршруты, бэкенды и их блоки.

use serde_json::{Value, json};

use super::{CONTENT_TYPE, object};

pub(super) fn sites_schema() -> Value {
    json!({
        "type": "object",
        "description": "Сайты по имени хоста. Имя хоста в нижнем регистре; шаблон \"*.example.com\" берите в кавычки; \"*\" — все остальные хосты. Сайт на дополнительном адресе: \"example.com@имя\" (имя из listen.more).",
        "additionalProperties": { "$ref": "#/$defs/site" }
    })
}

/// `forward_auth` of a site or of a route.
pub(super) fn forward_auth_schema() -> Value {
    let mut block = object(
        json!({
            "route": { "type": "string", "pattern": "^[A-Za-z0-9_.-]{1,64}$", "description": "Имя маршрута (name), серверы которого спрашивают." },
            "uri": { "type": "string", "pattern": "^/[!-\"$-~]*$", "default": "/", "description": "Путь вопроса, вместе со строкой запроса." },
            "copy_headers": { "type": "array", "items": { "type": "string", "pattern": "^[A-Za-z0-9_-]+$" }, "description": "Заголовки хорошего ответа, с которыми запрос идёт дальше. То, что под этими именами прислал клиент, дальше не идёт никогда." }
        }),
        &["route"],
    );
    block["description"] = json!("Перед каждым запросом спросить сервис входа: ответ 2xx пропускает, любой другой получает клиент.");
    json!({ "anyOf": [{ "enum": ["off"] }, block] })
}

/// `mirror` of a route, or of a site in the short form.
pub(super) fn mirror_schema() -> Value {
    let mut block = object(
        json!({
            "to": { "$ref": "#/$defs/backends", "description": "Серверы, которым идут копии." },
            "route": { "type": "string", "pattern": "^[A-Za-z0-9_.-]{1,64}$", "description": "Вместо to: имя маршрута (name), серверам которого идут копии." },
            "sample": { "type": "string", "pattern": "^[0-9]+(\\.[0-9]+)?%$", "default": "100%", "description": "Доля запросов, у которых есть копия." },
            "body": { "type": "boolean", "default": true, "description": "Копировать и тело. false — копия без тела." },
            "max_body": { "$ref": "#/$defs/size", "description": "У запроса с телом больше этого копии нет. По умолчанию 64k, до 64m." },
            "timeout": { "$ref": "#/$defs/duration", "description": "Сколько может длиться копия вместе с ответом. По умолчанию 5s." },
            "max_copies": { "type": "integer", "minimum": 1, "maximum": 100000, "default": 1000, "description": "Сколько копий может быть в пути одновременно. Лишние не делаются и считаются." }
        }),
        &[],
    );
    block["oneOf"] = json!([{ "required": ["to"] }, { "required": ["route"] }]);
    block["description"] = json!("Копии запросов другим серверам. Их ответ выбрасывается, клиент их не ждёт.");
    block
}

/// `replace` of a site or of a route.
pub(super) fn replace_schema() -> Value {
    let one = object(
        json!({
            "from": { "type": "string", "minLength": 1, "maxLength": 1024, "description": "Что искать, как есть: не регулярное выражение." },
            "to": { "type": "string", "maxLength": 65536, "description": "Что поставить вместо. С %[...] — формат журнала, который вычисляется один раз на ответ." },
            "once": { "type": "boolean", "default": false, "description": "Только первое вхождение в ответе." }
        }),
        &["from", "to"],
    );
    let list = json!({ "type": "array", "minItems": 1, "maxItems": 100, "items": one });
    let mut block = object(
        json!({
            "before": { "type": "string", "maxLength": 65536, "description": "Текст перед телом. С %[...] — формат журнала." },
            "after": { "type": "string", "maxLength": 65536, "description": "Текст после тела. С %[...] — формат журнала." },
            "strings": list,
            "types": { "type": "array", "minItems": 1, "items": { "type": "string", "pattern": CONTENT_TYPE }, "description": "Типы содержимого. По умолчанию [text/html]." },
            "ignore_case": { "type": "boolean", "default": false, "description": "Не различать регистр латинских букв." }
        }),
        &[],
    );
    block["anyOf"] = json!([{ "required": ["strings"] }, { "required": ["before"] }, { "required": ["after"] }]);
    json!({ "description": "Замена строк в телах ответов.", "anyOf": [{ "enum": ["off"] }, list, block] })
}

/// `charset` of a site or of a route.
pub(super) fn charset_schema() -> Value {
    let name = json!({ "type": "string", "pattern": "^[A-Za-z0-9_.:-]{1,40}$", "description": "Имя кодировки, например utf-8; off — ничего не добавлять." });
    let types = json!({ "type": "array", "minItems": 1, "items": { "type": "string", "pattern": CONTENT_TYPE }, "description": "Типы содержимого. По умолчанию text/html, text/plain, text/css, text/xml, text/javascript, application/javascript." });
    json!({ "description": "Добавить charset к Content-Type ответов, где его нет. Само тело не меняется.", "anyOf": [name, object(json!({ "name": name, "types": types }), &["name"])] })
}

/// `visitor_id` of a site.
pub(super) fn visitor_id_schema() -> Value {
    let block = object(
        json!({
            "name": { "type": "string", "pattern": "^[A-Za-z0-9_.-]{1,64}$", "default": "visitor", "description": "Имя cookie." },
            "max_age": { "anyOf": [{ "enum": ["session"] }, { "type": "string", "pattern": "^[1-9][0-9]*d$" }, { "$ref": "#/$defs/duration" }], "default": "365d", "description": "Сколько живёт cookie; session — до закрытия браузера." },
            "domain": { "type": "string", "minLength": 1, "description": "Домен cookie: example.com — и для поддоменов." },
            "path": { "type": "string", "pattern": "^/[A-Za-z0-9/._~-]*$", "default": "/", "description": "Путь cookie." },
            "same_site": { "enum": ["lax", "strict", "none", "off"], "default": "lax", "description": "Атрибут SameSite; off — без него." },
            "http_only": { "type": "boolean", "default": true, "description": "Скрипты страницы cookie не видят." },
            "secure": { "type": "boolean", "description": "Только по HTTPS. По умолчанию true, если у сайта есть TLS." }
        }),
        &[],
    );
    json!({ "description": "Случайный id посетителя в cookie. В журнале и правилах — var(txn.visitor_id).", "anyOf": [{ "enum": ["on", "off"] }, block] })
}

/// Rules that tie `files` to the other keys of a route, or of a site in short form. `strip` needs a
/// route with a prefix, which a site in short form is not.
fn files_conditions(route: bool) -> Vec<Value> {
    let server_keys: Vec<Value> = crate::decode::files::NEEDS_SERVERS.iter().map(|k| json!({ "required": [k] })).collect();
    let prefix = json!({ "required": ["path"], "properties": { "path": { "pattern": "^/.+/\\*$" } } });
    vec![
        json!({
            "if": { "required": ["files"], "not": { "required": ["to"] } },
            "then": { "not": { "anyOf": server_keys } }
        }),
        json!({
            "if": { "anyOf": [{ "required": ["to"] }, { "required": ["fastcgi"] }] },
            "then": { "properties": { "files": { "properties": { "fallback": { "anyOf": [{ "type": "string", "pattern": "\\{path\\}" }, { "type": "array", "items": { "pattern": "\\{path\\}" } }] } } } } }
        }),
        json!({
            "if": { "required": ["files"], "properties": { "files": { "type": "object", "required": ["strip"], "properties": { "strip": { "const": true } } } } },
            "then": if route { prefix } else { json!(false) }
        }),
    ]
}

pub(super) fn site_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "oneOf": [
            { "required": ["routes"], "not": { "anyOf": [{ "required": ["to"] }, { "required": ["files"] }] } },
            { "anyOf": [{ "required": ["to"] }, { "required": ["files"] }], "not": { "required": ["routes"] } }
        ],
        "allOf": files_conditions(false),
        "properties": {
            "import": { "$ref": "#/$defs/import" },
            "to": { "$ref": "#/$defs/backends", "description": "Короткая форма: один маршрут /*." },
            "files": { "$ref": "#/$defs/files", "description": "Короткая форма: файлы с диска на всех путях. С to — то же, а что не найдено, идёт серверам." },
            "balance": { "$ref": "#/$defs/balance", "description": "Только вместе с to. По умолчанию round-robin." },
            "hash": { "$ref": "#/$defs/hash", "description": "Только вместе с to. Для balance source|uri|url_param|hdr." },
            "health": { "$ref": "#/$defs/health", "description": "Только вместе с to." },
            "timeouts": { "$ref": "#/$defs/httpTimeouts", "description": "Только вместе с to." },
            "backend_tls": { "$ref": "#/$defs/backendTls", "description": "Только вместе с to." },
            "server_socket": { "$ref": "#/$defs/serverSocket", "description": "Только вместе с to. Откуда и с какими параметрами сокета подключаться к серверам." },
            "cookie": { "$ref": "#/$defs/cookie", "description": "Только вместе с to." },
            "retries": { "type": "integer", "minimum": 0, "maximum": 10, "description": "Только вместе с to. Повторы при отказе подключения. По умолчанию 3." },
            "retry_on": { "$ref": "#/$defs/retryOn", "description": "Только вместе с to." },
            "redispatch": { "$ref": "#/$defs/redispatch", "description": "Только вместе с to." },
            "persist": { "type": "boolean", "default": false, "description": "Только вместе с to. option persist." },
            "use_server": { "type": "array", "items": { "type": "string" }, "description": "Только вместе с to. Строки «имя [if|unless условие]»." },
            "force_persist": { "type": "array", "items": { "type": "string", "pattern": "^(if|unless) " }, "description": "Только вместе с to." },
            "ignore_persist": { "type": "array", "items": { "type": "string", "pattern": "^(if|unless) " }, "description": "Только вместе с to." },
            "be_unpublished": { "type": "boolean", "default": false, "description": "Только вместе с to. Маршрут стартует снятым с публикации (publish backend)." },
            "force_be_switch": { "type": "array", "items": { "type": "string", "pattern": "^(if|unless) " }, "description": "Только вместе с to. Пока условие выполнено, снятый с публикации маршрут принимает запросы." },
            "stick": { "type": "array", "items": { "type": "string" }, "description": "Только вместе с to. Строки stick match|on|store-request|store-response без слова stick." },
            "allbackups": { "type": "boolean", "default": false, "description": "Только вместе с to." },
            "abort_on_close": { "type": "boolean", "default": true, "description": "Только вместе с to. Клиент HTTP/1, закрывший соединение до ответа, отменяет запрос и на сервере." },
            "prefer_last_server": { "type": "boolean", "default": false, "description": "Только вместе с to." },
            "fullconn": { "type": "integer", "minimum": 1, "maximum": 10000000, "description": "Только вместе с to." },
            "pool_max_conn": { "type": "integer", "minimum": -1, "description": "Только вместе с to. -1 — без лимита." },
            "pool_purge_delay": { "$ref": "#/$defs/duration", "description": "Только вместе с to." },
            "max_keep_alive_queue": { "type": "integer", "minimum": -1, "description": "Только вместе с to. -1 — без лимита." },
            "server_state": { "type": "string", "description": "Откуда читается состояние серверов при старте: global (файл server-state-file), off или путь к файлу состояния (load-server-state-from-file local)." },
            "checkcache": { "type": "boolean", "default": false, "description": "Только вместе с to." },
            "compress": {
                "description": "Сжатие ответов. По умолчанию выключено.",
                "anyOf": [
                    { "enum": ["on", "off"] },
                    object(json!({
                        "algorithms": { "type": "array", "minItems": 1, "uniqueItems": true, "items": { "enum": ["br", "gzip", "deflate"] }, "description": "По умолчанию [br, gzip]." },
                        "types": { "type": "array", "minItems": 1, "items": { "type": "string", "pattern": CONTENT_TYPE } },
                        "min_size": { "$ref": "#/$defs/size" },
                        "level": { "type": "integer", "minimum": 1, "maximum": 11 },
                        "offload": { "type": "boolean", "default": false, "description": "Не говорить серверам, что клиент принимает сжатые ответы: сжимает только прокси." },
                        "requests": { "enum": ["off", "gzip", "deflate", "br"], "default": "off", "description": "Чем сжимать тела запросов для серверов: они должны это понимать." }
                    }), &[]),
                    object(json!({
                        "algorithms": { "const": "off", "description": "off — ответы не сжимаются, сжимаются только запросы (requests)." },
                        "types": { "type": "array", "minItems": 1, "items": { "type": "string", "pattern": CONTENT_TYPE } },
                        "min_size": { "$ref": "#/$defs/size" },
                        "level": { "type": "integer", "minimum": 1, "maximum": 11 },
                        "requests": { "enum": ["gzip", "deflate", "br"], "description": "Обязателен вместе с algorithms: off." }
                    }), &["algorithms", "requests"])
                ]
            },
            "decompress": {
                "description": "Распаковка сжатых тел. По умолчанию выключена.",
                "anyOf": [
                    { "enum": ["off"] },
                    object(decompress_props("request"), &["request"]),
                    object(decompress_props("response"), &["response"])
                ]
            },
            "client_auth": { "$ref": "#/$defs/clientAuth" },
            "cache": object(json!({
                "size": { "$ref": "#/$defs/size", "description": "Объём кеша на поток." },
                "max_object": { "$ref": "#/$defs/size", "description": "По умолчанию size/256, не больше size/2." },
                "max_age": { "$ref": "#/$defs/duration", "description": "По умолчанию 60s." },
                "vary": { "type": "boolean", "default": true },
                "disk": object(json!({
                    "path": { "type": "string", "minLength": 1, "description": "Каталог только для кеша этого сайта. Создаётся с правами 0700 для пользователя run.user." },
                    "size": { "$ref": "#/$defs/size", "description": "Сколько места могут занять все файлы." },
                    "max_object": { "$ref": "#/$defs/size", "description": "По умолчанию size/10, но не больше 1g; не больше size/2." },
                    "min_free": { "$ref": "#/$defs/size", "description": "Пока на диске свободно меньше, новое не сохраняется. По умолчанию 1g." }
                }), &["path", "size"]),
                "stale": object(json!({
                    "if_error": { "$ref": "#/$defs/duration", "description": "Сколько после свежести ответ отдаётся вместо ошибки сервера. По умолчанию не отдаётся." },
                    "while_revalidate": { "$ref": "#/$defs/duration", "description": "Сколько после свежести ответ отдаётся сразу, пока обновляется. По умолчанию не отдаётся." },
                    "max": { "$ref": "#/$defs/duration", "description": "Не дольше, что бы ни просил сервер в Cache-Control. По умолчанию 168h." },
                    "after": { "$ref": "#/$defs/duration", "description": "Сколько ждать сервер, когда есть чем его заменить. По умолчанию 2s." },
                    "statuses": { "type": "array", "items": { "type": "integer", "anyOf": [{ "enum": [403, 404, 429] }, { "minimum": 500, "maximum": 599 }] }, "description": "Какие коды сервера считаются ошибкой. По умолчанию 500, 502, 503, 504." }
                }), &[]),
                "keep": { "$ref": "#/$defs/duration", "description": "Сколько ответ хранится после свежести, чтобы спросить сервер, годится ли он ещё. По умолчанию не хранится." },
                "coalesce": {
                    "description": "Один запрос к серверу за всех, кто ждёт того же ответа. По умолчанию false.",
                    "anyOf": [
                        { "type": "boolean" },
                        object(json!({ "wait": { "$ref": "#/$defs/duration", "description": "Сколько ждать начала ответа, прежде чем спросить самому. По умолчанию 5s." } }), &[])
                    ]
                },
                "slice": { "$ref": "#/$defs/size", "description": "Файлы, от которых просят часть, берутся и хранятся кусками такого размера: от 1m до 256m." },
                "valid": {
                    "type": "object",
                    "description": "Сроки ответов, которые сами их не называют, по кодам. own — только если ответ его называет.",
                    "propertyNames": { "enum": crate::decode::CACHEABLE.map(|status| status.to_string()) },
                    "additionalProperties": { "anyOf": [{ "$ref": "#/$defs/duration" }, { "enum": ["own"] }] }
                }
            }), &["size"]),
            "routes": { "type": "array", "minItems": 1, "items": { "$ref": "#/$defs/route" } },
            "tls": {
                "description": "auto (по умолчанию), internal (свой центр сертификации этого сервера, для внутренних имён), on_demand (сертификат на каждое имя при первом обращении, см. tls.on_demand), off, блок с cert и key или {acme: NAME} — сертификат из секции acme.NAME.",
                "anyOf": [
                    { "enum": ["auto", "internal", "on_demand", "off"] },
                    object(json!({
                        "cert": { "type": "string", "minLength": 1 },
                        "key": { "type": "string", "minLength": 1 }
                    }), &["cert", "key"]),
                    object(json!({
                        "acme": { "type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$", "description": "Имя секции блока acme (default — tls.acme_*)." },
                        "on_demand": { "type": "boolean", "default": false, "description": "Сертификат на каждое имя при первом обращении (см. tls.on_demand)." },
                        "dns_provider": { "$ref": "#/$defs/dnsProvider", "description": "Имя этого сайта доказывается через dns-01 этим провайдером, какой бы ни была проверка секции." }
                    }), &[])
                ]
            },
            "rate_limit": { "$ref": "#/$defs/rate" },
            "bandwidth": { "$ref": "#/$defs/bandwidthNames" },
            "spoe": { "$ref": "#/$defs/spoeNames" },
            "forward_auth": { "$ref": "#/$defs/forwardAuth" },
            "tracing": { "$ref": "#/$defs/traceUse" },
            "max_body": { "$ref": "#/$defs/maxBody" },
            "replace": { "$ref": "#/$defs/replace" },
            "signed": { "$ref": "#/$defs/signed" },
            "ssi": { "$ref": "#/$defs/ssi" },
            "charset": { "$ref": "#/$defs/charset" },
            "mirror": { "$ref": "#/$defs/mirror", "description": "Только вместе с to. Копии запросов другим серверам." },
            "http": { "enum": ["redirect", "serve"], "description": "Обычный HTTP при наличии HTTPS: redirect (по умолчанию) или serve." },
            "response_headers": { "$ref": "#/$defs/headerRules", "description": "Заголовки ответа для всех маршрутов сайта." },
            "acls": { "$ref": "#/$defs/acls" },
            "http_request": { "type": "array", "items": { "type": "string" }, "description": "Правила http-request (синтаксис HAProxy)." },
            "http_response": { "type": "array", "items": { "type": "string" }, "description": "Правила http-response (синтаксис HAProxy)." },
            "http_after_response": { "type": "array", "items": { "type": "string" }, "description": "Правила http-after-response: после http-response, на каждом ответе." },
            "errorfiles": { "type": "string", "minLength": 1, "description": "Имя секции http_errors, которую сайт импортирует." },
            "errors": { "description": "Страницы этого сайта; перекрывают импортированную секцию.", "type": "object",
                "propertyNames": { "enum": ["200", "400", "401", "403", "404", "405", "407", "408", "410", "411", "413", "414", "415", "416", "421", "422", "425", "429", "431", "500", "501", "502", "503", "504"] },
                "additionalProperties": { "anyOf": [ { "type": "string", "minLength": 1 }, object(json!({ "loc": { "type": "string", "minLength": 1 }, "code": { "enum": [302, 303], "default": 302 } }), &["loc"]), object(json!({ "text": { "type": "string" }, "content_type": { "type": "string", "minLength": 1 }, "headers": { "type": "object", "additionalProperties": { "type": "string" } } }), &["text", "content_type"]) ] }
            },
            "visitor_id": { "$ref": "#/$defs/visitorId" },
            "unique_id": object(json!({
                "format": { "type": "string", "minLength": 1, "description": "Строка log-format: id запроса." },
                "header": { "type": "string", "pattern": "^[A-Za-z0-9_-]+$", "description": "Заголовок, в который уходит id на бэкенд." }
            }), &["format"]),
            "alerts": { "$ref": "#/$defs/alerts", "description": "Письма о смене состояния серверов. У сайта с routes наследуется маршрутами, у каждого ключи перекрывают его." },
            "fastcgi": { "$ref": "#/$defs/fastcgiUse", "description": "Сервер говорит FastCGI: имя из fastcgi_apps или блок приложения." },
            "uwsgi": { "$ref": "#/$defs/uwsgi" },
            "scgi": { "$ref": "#/$defs/scgi" },
            "log": site_log_schema(),
            "captures": object(json!({
                "request": { "type": "array", "maxItems": 16, "items": { "$ref": "#/$defs/captureSpec" } },
                "response": { "type": "array", "maxItems": 16, "items": { "$ref": "#/$defs/captureSpec" } }
            }), &[]),
            "options": object(json!({
                "connection": { "enum": ["keep-alive", "close", "server-close"], "default": "keep-alive" },
                "dontlog_normal": { "type": "boolean", "default": false },
                "originalto": { "type": "boolean", "default": false },
                "proxy_headers": { "type": "boolean", "default": false, "description": "Перед прокси: запрос с адресом в первой строке (GET http://…) показывает пароль в Proxy-Authorization, а не в Authorization, и правило auth отвечает 407 (option http-use-proxy-header)." },
                "forwarded": {
                    "description": "Заголовок Forwarded (RFC 7239) для сервера. true: proto и for.",
                    "anyOf": [
                        { "type": "boolean", "default": false },
                        { "type": "array", "items": { "enum": ["proto", "host", "by", "by_port", "for", "for_port"] } }
                    ]
                },
                "send_name_header": { "type": "string", "pattern": "^[A-Za-z0-9_-]+$" },
                "h1_case_client": { "type": "array", "maxItems": 256, "items": { "type": "string", "minLength": 1 }, "description": "Имена заголовков ответа клиенту по HTTP/1 в нужном регистре (h1-case-adjust)." },
                "h1_case_server": { "type": "array", "maxItems": 256, "items": { "type": "string", "minLength": 1 }, "description": "То же для запроса к серверу по HTTP/1." },
                "restrict_req_hdr_names": { "enum": ["preserve", "delete", "reject"], "description": "По умолчанию preserve, а для FastCGI delete." }
            }), &[])
        }
    })
}

pub(super) fn route_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "anyOf": [
            { "required": ["redirect"], "not": { "anyOf": [{ "required": ["to"] }, { "required": ["files"] }] } },
            { "required": ["to"], "not": { "required": ["redirect"] } },
            { "required": ["files"], "not": { "required": ["redirect"] } },
            { "required": ["use_route"] },
            { "required": ["stats"], "not": { "anyOf": [{ "required": ["to"] }, { "required": ["files"] }, { "required": ["redirect"] }] } }
        ],
        "allOf": files_conditions(true),
        "properties": {
            "import": { "$ref": "#/$defs/import" },
            "name": { "type": "string", "pattern": "^[A-Za-z0-9_.-]{1,64}$", "description": "Имя маршрута: по нему другой сервер ставит track. Уникально в конфиге." },
            "id": { "type": "integer", "minimum": 1, "maximum": 4294967295_u64, "description": "Номер прокси (HAProxy id). Уникален во всей конфигурации; без него выдаётся по порядку с 2, пропуская записанные." },
            "guid": { "type": "string", "minLength": 1, "maxLength": 127, "pattern": "^[A-Za-z0-9._:-]+$", "description": "Глобальное имя (HAProxy guid). Уникально во всей конфигурации: и у серверов, и у прокси, и у слушателей." },
            "path": { "type": "string", "pattern": "^/", "description": "Точный путь или префикс /v1/*. По умолчанию /*." },
            "methods": { "type": "array", "items": { "type": "string", "pattern": "^[A-Z]+$" } },
            "header": {
                "type": "object",
                "description": "Условия по заголовкам запроса. * — заголовок должен быть.",
                "additionalProperties": { "type": "string" }
            },
            "query": {
                "type": "object",
                "description": "Условия по параметрам запроса. * — параметр должен быть.",
                "additionalProperties": { "type": "string" }
            },
            "by_name": { "enum": [true, false, "only"], "description": "Формат use_route другого маршрута может назвать этот; only — и сам по себе он не выбирается. По умолчанию false." },
            "use_route": { "type": "string", "minLength": 1, "description": "Вместо to, files и redirect: запрос берёт маршрут с этим именем, на любом сайте. Или формат %[...] — тогда только маршрут с by_name; если такого нет, последний маршрут сайта, у которого нет условий." },
            "if": { "type": "string", "minLength": 1, "description": "Условие HAProxy, после остальных условий маршрута: { src 10.0.0.0/8 } !admin || { var(txn.kind) -m str api }. Имена — из acls сайта." },
            "unless": { "type": "string", "minLength": 1, "description": "То же условие наоборот: маршрут подходит, если оно не выполняется. Вместе с if нельзя." },
            "to": { "$ref": "#/$defs/backends" },
            "files": { "$ref": "#/$defs/files", "description": "Файлы с диска: что там есть, отдаётся без серверов. Без to то, что не найдено, — 404." },
            "redirect": { "$ref": "#/$defs/redirect" },
            "stats": { "$ref": "#/$defs/statsPage" },
            "balance": { "$ref": "#/$defs/balance", "description": "По умолчанию round-robin." },
            "hash": { "$ref": "#/$defs/hash", "description": "Для balance source|uri|url_param|hdr." },
            "health": { "$ref": "#/$defs/health" },
            "timeouts": { "$ref": "#/$defs/httpTimeouts" },
            "backend_tls": { "$ref": "#/$defs/backendTls" },
            "server_socket": { "$ref": "#/$defs/serverSocket", "description": "Откуда и с какими параметрами сокета подключаться к серверам." },
            "cookie": { "$ref": "#/$defs/cookie", "description": "Постоянство по cookie (только для проксирования)." },
            "retries": { "type": "integer", "minimum": 0, "maximum": 10, "description": "Повторы при отказе подключения. По умолчанию 3." },
            "retry_on": { "$ref": "#/$defs/retryOn" },
            "redispatch": { "$ref": "#/$defs/redispatch" },
            "persist": { "type": "boolean", "default": false, "description": "option persist: слать на сервер cookie, даже если он недоступен." },
            "use_server": { "type": "array", "items": { "type": "string" }, "description": "Строки «имя [if|unless условие]»." },
            "force_persist": { "type": "array", "items": { "type": "string", "pattern": "^(if|unless) " } },
            "ignore_persist": { "type": "array", "items": { "type": "string", "pattern": "^(if|unless) " } },
            "be_unpublished": { "type": "boolean", "default": false, "description": "Маршрут стартует снятым с публикации (publish backend)." },
            "force_be_switch": { "type": "array", "items": { "type": "string", "pattern": "^(if|unless) " }, "description": "Пока условие выполнено, снятый с публикации маршрут принимает запросы." },
            "stick": { "type": "array", "items": { "type": "string" }, "description": "Строки stick match|on|store-request|store-response без слова stick." },
            "allbackups": { "type": "boolean", "default": false },
            "server_state": { "type": "string", "description": "Откуда читается состояние серверов при старте: global (файл server-state-file), off или путь к файлу состояния (load-server-state-from-file local)." },
            "abort_on_close": { "type": "boolean", "default": true, "description": "Клиент HTTP/1, закрывший соединение до ответа, отменяет запрос и на сервере." },
            "prefer_last_server": { "type": "boolean", "default": false },
            "fullconn": { "type": "integer", "minimum": 1, "maximum": 10000000 },
            "pool_max_conn": { "type": "integer", "minimum": -1 },
            "pool_purge_delay": { "$ref": "#/$defs/duration" },
            "max_keep_alive_queue": { "type": "integer", "minimum": -1 },
            "checkcache": { "type": "boolean" },
            "headers": { "$ref": "#/$defs/headerRules", "description": "Только для проксирования." },
            "response_headers": { "$ref": "#/$defs/headerRules", "description": "Заголовки ответа клиенту." },
            "bandwidth": { "$ref": "#/$defs/bandwidthNames" },
            "spoe": { "$ref": "#/$defs/spoeNames" },
            "forward_auth": { "$ref": "#/$defs/forwardAuth" },
            "tracing": { "$ref": "#/$defs/traceUse" },
            "max_body": { "$ref": "#/$defs/maxBody" },
            "replace": { "$ref": "#/$defs/replace" },
            "signed": { "$ref": "#/$defs/signed" },
            "ssi": { "$ref": "#/$defs/ssi" },
            "charset": { "$ref": "#/$defs/charset" },
            "mirror": { "$ref": "#/$defs/mirror" },
            "http_request": { "type": "array", "items": { "type": "string" } },
            "http_response": { "type": "array", "items": { "type": "string" } },
            "http_after_response": { "type": "array", "items": { "type": "string" }, "description": "Правила http-after-response маршрута." },
            "alerts": { "$ref": "#/$defs/alerts", "description": "Письма о смене состояния серверов. У сайта с routes наследуется маршрутами, ключи маршрута перекрывают его." },
            "fastcgi": { "$ref": "#/$defs/fastcgiUse", "description": "Сервер говорит FastCGI: имя из fastcgi_apps или блок приложения." },
            "uwsgi": { "$ref": "#/$defs/uwsgi" },
            "scgi": { "$ref": "#/$defs/scgi" }
        }
    })
}

/// `stats`: the statistics page of a route.
pub(super) fn stats_page_schema() -> Value {
    let shown = |what: &str| json!({ "description": what, "anyOf": [{ "type": "boolean" }, { "type": "string", "minLength": 1, "maxLength": 256 }] });
    let mut block = object(
        json!({
            "uri": { "type": "string", "pattern": "^/[!$-;=?-\\[\\]-~]*$", "maxLength": 256, "description": "Адрес страницы: на неё идут запросы, у которых путь вместе со строкой запроса начинается так. За ним: ;csv, ;json, ;typed, ;up, ;no-maint, ;norefresh." },
            "title": { "type": "string", "minLength": 1, "maxLength": 256, "description": "Заголовок страницы." },
            "description": shown("Описание под заголовком: true — run.description, или свой текст. По умолчанию не показывается."),
            "node": shown("Имя узла: true — run.node или имя машины, или своё. По умолчанию не показывается."),
            "version": { "type": "boolean", "default": false, "description": "Показывать версию UniProxy." },
            "refresh": { "$ref": "#/$defs/duration", "description": "Как часто браузер обновляет страницу, от 1s. По умолчанию не обновляет." },
            "scope": { "type": "array", "minItems": 1, "items": { "type": "string", "minLength": 1, "maxLength": 256 }, "description": "Какие фронтенды, маршруты и TCP-слушатели видны, по именам. По умолчанию все." },
            "legends": { "type": "boolean", "default": false, "description": "Показывать режим и номера прокси и серверов." },
            "admin": { "type": "array", "items": { "type": "string", "pattern": "^(if|unless) " }, "description": "Кто может менять состояние серверов: подошло одно из условий. По умолчанию никто. Нужен вход или условие по адресу." },
            "public": { "type": "boolean", "default": false, "description": "Страница нарочно открыта всем. Без этого страница без входа и без условия по адресу — ошибка." }
        }),
        &["uri"],
    );
    block["description"] = json!("Страница статистики (HAProxy stats enable). Вместо to, files и redirect.");
    block
}

/// `files`: a path to the root with every default, or a block. Names are checked here only as far
/// as a pattern can say it; the decoder has the rest.
pub(super) fn files_schema() -> Value {
    let name = "^[^/\\x00-\\x1f\\x7f]+$";
    json!({
        "description": "Файлы с диска: путь к каталогу или блок с root и остальными ключами.",
        "anyOf": [
            { "type": "string", "minLength": 1, "description": "Каталог со всеми значениями по умолчанию." },
            object(json!({
                "root": { "type": "string", "minLength": 1, "description": "Каталог. Символическая ссылка здесь проходится, в том числе когда её меняют (current -> releases/42)." },
                "index": {
                    "description": "Имена, которые пробуют для пути, оканчивающегося на /. По умолчанию index.html; [] — без index.",
                    "anyOf": [
                        { "type": "string", "pattern": name, "not": { "enum": [".", ".."] } },
                        { "type": "array", "items": { "type": "string", "pattern": name, "not": { "enum": [".", ".."] } } }
                    ]
                },
                "fallback": {
                    "description": "Что получает путь, которого нет: /index.html для одностраничных приложений или список, где {path} — запрошенное имя, а последним может быть код: [\"{path}.html\", \"=404\"]. С to — только имена с {path}.",
                    "anyOf": [{ "type": "string", "minLength": 1, "pattern": "^/?[^/\\x00-\\x1f\\x7f]+(/[^/\\x00-\\x1f\\x7f]+)*$", "not": { "pattern": "(^|/)\\.\\.?(/|$)" } }, { "type": "array", "minItems": 1, "maxItems": 10, "items": { "type": "string", "minLength": 1, "pattern": "^/?[^/\\x00-\\x1f\\x7f]+(/[^/\\x00-\\x1f\\x7f]+)*$", "not": { "pattern": "(^|/)\\.\\.?(/|$)" } } }]
                },
                "strip": { "type": "boolean", "default": false, "description": "Префикс path маршрута не входит в имя на диске." },
                "precompressed": {
                    "description": "a.css.br, a.css.zst, a.css.gz рядом с a.css отдаются тем, кто их берёт. true — все три; false или off — нет; список — в этом порядке.",
                    "anyOf": [
                        { "type": "boolean" },
                        { "enum": ["off"] },
                        { "type": "array", "minItems": 1, "uniqueItems": true, "items": { "enum": ["br", "zstd", "gzip"] } }
                    ]
                },
                "hidden": { "type": "boolean", "default": false, "description": "Имена с точкой в начале отдаются. /.well-known/ отдаётся всегда." },
                "random_index": { "type": "boolean", "default": false, "description": "Для пути, оканчивающегося на /, — случайный файл каталога. Вместо index." },
                "listing": { "type": "boolean", "default": false, "description": "Каталог без index показывается списком." },
                "symlinks": { "enum": ["inside", "none", "any"], "default": "inside", "description": "inside: ссылки идут, пока остаются внутри root; none: ссылка не найдена; any: куда угодно." }
            }), &["root"])
        ]
    })
}

pub(super) fn backends_schema() -> Value {
    json!({
        "description": "Один адрес, один блок или непустой список.",
        "anyOf": [
            { "$ref": "#/$defs/backendItem" },
            { "type": "array", "minItems": 1, "items": { "$ref": "#/$defs/backendItem" } }
        ]
    })
}

pub(super) fn retry_on_schema() -> Value {
    json!({
        "description": "Какие отказы повторять (retry-on): слова через пробел или список.",
        "anyOf": [
            { "type": "string" },
            { "type": "array", "items": { "anyOf": [
                { "enum": ["none", "conn-failure", "safe-empty-response", "empty-response", "junk-response", "response-timeout", "0rtt-rejected", "all-retryable-errors"] },
                { "enum": [401, 403, 404, 408, 425, 429, 500, 501, 502, 503, 504] },
                { "type": "string", "enum": ["401", "403", "404", "408", "425", "429", "500", "501", "502", "503", "504"] }
            ] } }
        ]
    })
}

pub(super) fn redispatch_schema() -> Value {
    json!({
        "description": "option redispatch: true, false или целое (интервал). По умолчанию false.",
        "anyOf": [ { "type": "boolean" }, { "type": "integer" } ]
    })
}

pub(super) fn cookie_schema() -> Value {
    object(json!({
        "name": { "type": "string", "pattern": "^[A-Za-z0-9_.-]{1,64}$", "description": "Имя cookie." },
        "mode": { "enum": ["insert", "rewrite", "prefix"], "default": "insert", "description": "insert: UniProxy ставит cookie; rewrite: значение cookie сервера заменяется id; prefix: id ставится перед значением cookie сервера." },
        "preserve": { "type": "boolean", "default": false, "description": "Только insert: cookie, которую ставит сам сервер, не трогается." },
        "indirect": { "type": "boolean", "default": false, "description": "Убрать cookie из запроса к серверу." },
        "nocache": { "type": "boolean", "default": false, "description": "Cache-Control: private к ответу с Set-Cookie." },
        "httponly": { "type": "boolean", "default": false },
        "secure": { "type": "boolean", "default": false },
        "domain": { "description": "Атрибут Domain: строка или список доменов.", "oneOf": [{ "type": "string", "maxLength": 253 }, { "type": "array", "items": { "type": "string", "maxLength": 253 } }] },
        "attrs": { "type": "array", "items": { "type": "string", "pattern": "^[^;\\x00-\\x1f\\x7f]+$" }, "description": "Атрибуты Set-Cookie как есть: без ; и управляющих символов." },
        "postonly": { "type": "boolean", "default": false, "description": "Ставить cookie только в ответах на POST." },
        "maxidle": { "$ref": "#/$defs/duration", "description": "Просрочка после простоя." },
        "maxlife": { "$ref": "#/$defs/duration", "description": "Просрочка с первого визита." },
        "dynamic": { "type": "boolean", "default": false },
        "dynamic_cookie_key": { "type": "string", "description": "Ключ для id серверов; нужен при dynamic: true." }
    }), &["name"])
}

pub(super) fn backend_tls_schema() -> Value {
    object(json!({
        "verify": { "type": "boolean", "default": true, "description": "false — только для тестовых стендов." },
        "ca": { "type": "string", "minLength": 1, "description": "PEM с доверенными CA (частная PKI)." },
        "sni": { "type": "string", "minLength": 1, "description": "Имя для SNI и проверки сертификата, или формат с %[…]: своё имя у каждого запроса, например %[req.hdr(host),host_only]." },
        "verify_host": { "type": "string", "minLength": 1, "description": "Имя, которое должен носить сертификат сервера; SNI не меняется." },
        "crl": { "type": "string", "minLength": 1, "description": "PEM со списками отзыва для сертификата сервера." },
        "cert": { "type": "string", "minLength": 1, "description": "PEM клиентского сертификата, который показываем серверу (с key)." },
        "key": { "type": "string", "minLength": 1, "description": "PEM ключа к cert." },
        "min_version": { "enum": ["1.2", "1.3"], "default": "1.2" },
        "max_version": { "enum": ["1.2", "1.3"], "default": "1.3" },
        "cipher_suites": { "type": "array", "minItems": 1, "items": { "type": "string" }, "description": "Наборы шифров TLS 1.2 и 1.3, по IANA или OpenSSL." },
        "curves": { "type": "array", "minItems": 1, "items": { "type": "string" }, "description": "X25519, P-256, P-384 (и их синонимы)." },
        "sigalgs": { "type": "array", "minItems": 1, "items": { "type": "string" }, "description": "Алгоритмы подписи сервера по именам OpenSSL." },
        "client_sigalgs": { "type": "array", "minItems": 1, "items": { "type": "string" }, "description": "Алгоритмы подписи клиентских сертификатов по именам OpenSSL." },
        "session_reuse": { "type": "boolean", "default": true, "description": "Возобновлять сессии TLS с серверами. false — полное рукопожатие на каждое соединение (HAProxy no-ssl-reuse)." },
        "early_data": { "type": "boolean", "default": false, "description": "Безопасный запрос без тела может уйти серверу HTTP/1.1 вместе с первым сообщением рукопожатия (0-RTT, HAProxy server allow-0rtt): если клиент сам прислал его ранними данными или задан retry_on: 0rtt-rejected." }
    }), &[])
}

pub(super) fn backend_item_schema() -> Value {
    json!({
        "anyOf": [
            { "$ref": "#/$defs/address" },
            object(json!({
                "addr": { "$ref": "#/$defs/address" },
                "weight": { "type": "integer", "minimum": 0, "maximum": 256, "default": 1, "description": "0: только клиенты, уже закреплённые за сервером (cookie, stick, use_server)." },
                "backup": { "type": "boolean", "default": false },
                "max_connections": { "type": "integer", "minimum": 1, "maximum": 10000000 },
                "tls": {
                    "description": "TLS к бэкенду; true — то же, что https:// в адресе. Блок: чем этот сервер отличается от backend_tls маршрута.",
                    "anyOf": [{ "type": "boolean", "default": false }, { "$ref": "#/$defs/backendTls" }]
                },
                "socket": { "$ref": "#/$defs/serverSocket", "description": "Чем соединения к этому серверу отличаются от server_socket маршрута." },
                "http2": { "type": "boolean", "default": false, "description": "HTTP/2 к серверу (gRPC); то же, что h2:// (с TLS) или h2c:// (без TLS) в адресе. С TLS сервер может выбрать HTTP/1.1." },
                "slowstart": { "$ref": "#/$defs/duration", "description": "После возврата в строй вес растёт от нуля до полного за это время." },
                "cookie": { "type": "string", "pattern": "^[A-Za-z0-9_.-]{1,64}$", "description": "Значение persistence-cookie этого сервера. Без ключа — значение выводится из адреса. off без кавычек — у сервера нет cookie (как у HAProxy), ответ такого сервера убирает cookie клиента." },
                "name": { "type": "string", "pattern": "^[A-Za-z0-9_.-]{1,64}$", "description": "Имя для use_server." },
                "id": { "type": "integer", "minimum": 1, "maximum": 4294967295_u64, "description": "Номер сервера в маршруте (HAProxy id). Уникален в маршруте; без него номер выдаётся по порядку, пропуская записанные." },
                "guid": { "type": "string", "minLength": 1, "maxLength": 127, "pattern": "^[A-Za-z0-9._:-]+$", "description": "Глобальное имя сервера (HAProxy guid). Уникально во всей конфигурации." },
                "minconn": { "type": "integer", "minimum": 1, "maximum": 10000000, "description": "Нижний предел лимита при fullconn." },
                "check": super::health::server_check_schema(),
                "track": { "type": "string", "pattern": "^([A-Za-z0-9_.-]{1,64}/)?[A-Za-z0-9_.-]{1,64}$", "description": "Состояние этого сервера берётся у другого: [маршрут/]имя сервера. Без своих проверок." },
                "pool_max_conn": { "type": "integer", "minimum": -1, "description": "Сколько простаивающих соединений к этому серверу держать на весь процесс; -1 — без лимита. Без ключа — как у маршрута (HAProxy pool-max-conn)." },
                "pool_purge_delay": { "$ref": "#/$defs/duration", "description": "Сколько простаивающее соединение ждёт нового запроса. Без ключа — как у маршрута (HAProxy pool-purge-delay)." },
                "resolve": {
                    "type": "object",
                    "additionalProperties": false,
                    "description": "Что этот сервер сам хочет от адресов своего имени; остальное — как в dns (HAProxy resolve-prefer, resolve-net, resolve-opts).",
                    "properties": {
                        "prefer": { "enum": ["ipv4", "ipv6"], "description": "Какие адреса брать первыми." },
                        "networks": { "type": "array", "items": { "type": "string" }, "description": "Адреса из этих сетей идут первыми." },
                        "ignore_weight": { "type": "boolean", "default": false, "description": "Не брать веса из записей SRV." },
                        "distinct": { "enum": [true, false, "prefer"], "default": false, "description": "У серверов одного имени в этом списке разные адреса: true — всегда (кому не хватило, тот без запросов), prefer — пока адресов хватает." }
                    }
                },
                "max_reuse": { "type": "integer", "minimum": -1, "description": "Сколько раз соединение к этому серверу используется повторно после первого запроса, потом закрывается. -1 — без лимита, 0 — без keep-alive (HAProxy max-reuse)." },
                "non_stick": { "type": "boolean", "default": false, "description": "Для запросов, на которые ответил этот сервер, stick-записи не пишутся (non-stick в HAProxy)." },
                "redirect": { "type": "string", "pattern": "^https?://[^\\s]+$", "description": "GET и HEAD к этому серверу не передаются: клиент получает 302 на этот адрес, за которым следует путь запроса (HAProxy redir). Остальные методы сервер обслуживает как обычно." },
                "strict_max_connections": { "type": "boolean", "default": false, "description": "max_connections ограничивает и простаивающие соединения, а не только запросы: лишнее закрывается, когда нужно место (HAProxy strict-maxconn)." },
                "idle_ping": { "$ref": "#/$defs/duration", "description": "HTTP/2: сервер, который столько молчит, получает PING; без ответа соединение закрывается (HAProxy idle-ping)." },
                "pool_name": { "type": "string", "minLength": 1, "description": "Формат, например %[req.hdr(x-user)]: общие соединения только у запросов, для которых он даёт одно и то же (HAProxy pool-conn-name). Только HTTP-маршруты." },
                "websocket": { "enum": ["auto", "h1"], "default": "auto", "description": "Как WebSocket идёт к серверу с http2: auto — потоком HTTP/2, если сервер это умеет (RFC 8441), иначе соединением HTTP/1.1; h1 — всегда HTTP/1.1 (HAProxy ws)." },
                "maxqueue": { "type": "integer", "minimum": 0, "maximum": 10000000, "description": "Сколько закреплённых клиентов (cookie, stick, use_server) может ждать занятый сервер; остальных берёт другой. 0 — без лимита." },
                "disabled": { "type": "boolean", "default": false, "description": "Сервер стартует выключенным (maintenance): трафика нет, пока `enable server` в runtime API не включит его. Перезагрузка читает конфиг заново." },
                "on_marked_down": { "enum": ["shutdown-sessions"], "description": "Когда сервер упал или ушёл в обслуживание, его сессии закрываются сразу." },
                "on_marked_up": { "enum": ["shutdown-backup-sessions"], "description": "Когда сервер вернулся, сессии резервных серверов закрываются: клиенты переходят на него." },
                "send_proxy": { "enum": ["off", "v1", "v2"], "description": "Заголовок PROXY protocol перед каждым новым соединением к этому серверу, с адресами клиента, чей запрос его открыл (HAProxy send-proxy, send-proxy-v2). По умолчанию off." },
                "proxy_v2": object(json!({
                    "send": { "type": "array", "minItems": 1, "items": { "enum": crate::decode::proxy_v2::SEND }, "description": "Поля о клиенте, HAProxy proxy-v2-options: tls — был ли TLS и проверен ли сертификат, tls_cn — имя из сертификата клиента, tls_cipher — шифр, cert_sig_alg и cert_key_alg — подпись и ключ показанного сертификата, authority — имя из SNI, checksum — CRC32C, unique_id." },
                    "fields": { "type": "object", "minProperties": 1, "propertyNames": { "pattern": "^(0x[0-9a-fA-F]{1,2}|[0-9]{1,3})$" }, "additionalProperties": { "type": "string" }, "description": "Свои поля: тип и формат значения, например 0xE1: \"%[src]\" (HAProxy set-proxy-v2-tlv-fmt)." }
                }), &[]),
                "replicas": { "type": "integer", "minimum": 1, "maximum": 1000, "description": "Каждый адрес имени — отдельный сервер, не больше стольких (HAProxy server-template). Для SRV-имени (_http._tcp.app) — сколько записей брать, по умолчанию 10." }
            }), &["addr"])
        ]
    })
}

pub(super) fn hash_schema() -> Value {
    object(json!({
        "method": { "enum": ["rendezvous", "map-based", "consistent"], "default": "rendezvous", "description": "Выбор сервера по хешу. rendezvous — наш выбор по умолчанию." },
        "function": { "enum": ["sdbm", "djb2", "wt6", "crc32", "none"], "default": "wt6", "description": "Хеш-функция ключа запроса (balance uri, header, url_param). none: ключ — десятичное число." },
        "avalanche": { "type": "boolean", "description": "Дополнительно перемешать результат функции. По умолчанию true, при function: none — false." },
        "key": { "type": "string", "enum": ["name", "id", "id32", "guid", "addr", "addr-port"], "default": "name", "description": "Из чего точки сервера на кольце consistent (hash-key в HAProxy)." },
        "affinity": { "type": "string", "enum": ["maxconn", "always", "maxqueue"], "default": "maxconn", "description": "Что делать, когда сервер ключа занят (hash-preserve-affinity в HAProxy). maxconn: взять следующий для этого ключа; always: ждать в очереди своего сервера; maxqueue: ждать, пока его очередь не полна (maxqueue сервера)." },
        "balance_factor": { "type": "integer", "minimum": 0, "maximum": 4294967295u32, "description": "Ограничение нагрузки сервера в процентах от средней (HAProxy hash-balance-factor). 0 — выключено; 1..100 отвергается, как в HAProxy. Для consistent и rendezvous; map-based игнорирует." }
    }), &[])
}

/// The log settings of a site (`off`, `global`, or a block), and of a TCP listener (a boolean or
/// the same block).
/// `fields` of a log.
pub(super) fn log_fields_schema() -> Value {
    json!({ "type": "object", "maxProperties": 32, "propertyNames": { "pattern": "^[A-Za-z0-9_.-]{1,64}$" }, "additionalProperties": { "type": "string", "maxLength": 1024 }, "description": "Свои поля строк в формате json: имя и строка log-format, например %[req.hdr(user-agent)]." })
}

pub(super) fn site_log_schema() -> Value {
    json!({
        "description": "Журнал сайта: off (no log), global (log global) или блок со своими целями, тегом и видом строк.",
        "anyOf": [
            { "enum": ["off", "global"] },
            object(json!({
                "global": { "type": "boolean", "description": "Оставить общие цели и вывод журнала и добавить targets." },
                "targets": { "type": "array", "items": { "type": "string", "minLength": 1 }, "description": "Директивы syslog, как в log.targets. Без global только они." },
                "to": { "type": "array", "items": { "type": "string", "pattern": "^[A-Za-z0-9_.-]+$" }, "description": "Имена секций loggers, куда уходят строки сайта." },
                "tag": { "type": "string", "pattern": "^[A-Za-z0-9_.-]{1,32}$", "description": "Syslog-тег строк сайта." },
                "format": { "type": "string", "minLength": 1, "description": "Вид строк: default, json, httplog, clf или строка log-format." },
                "error_format": { "type": "string", "minLength": 1, "description": "Вид строк о соединениях, которые сорвались до запроса." },
                "fields": log_fields_schema(),
                "format_sd": { "type": "string", "pattern": "^\\[", "maxLength": 4096, "description": "Structured data RFC 5424, строка log-format, начинающаяся с [." }
            }), &[])
        ]
    })
}

/// The properties of `decompress`. The direction `opened` must be opened (`auto` or `always`), which the
/// decoder demands of at least one direction.
fn decompress_props(opened: &str) -> Value {
    let mut props = json!({
        "request": { "enum": ["off", "auto", "always"], "default": "off", "description": "Тела запросов — для серверов. auto: что можно; always: остальное не пропускается." },
        "response": { "enum": ["off", "auto", "always"], "default": "off", "description": "Тела ответов — для правил, кеша и клиентов." },
        "algorithms": { "type": "array", "minItems": 1, "uniqueItems": true, "items": { "enum": ["gzip", "deflate"] }, "description": "По умолчанию [gzip, deflate]." },
        "max_ratio": {
            "description": "Во сколько раз тело больше мегабайта может вырасти. По умолчанию 100; off — без предела.",
            "anyOf": [{ "enum": ["off"] }, { "type": "integer", "minimum": 1, "maximum": 10000 }]
        }
    });
    props[opened]["enum"] = json!(["auto", "always"]);
    props
}
