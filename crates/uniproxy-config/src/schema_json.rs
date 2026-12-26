//! JSON Schema (draft 2020-12) для редакторов. Описывает YAML-формат v1.
//!
//! Схема подсказывает редактору структуру и форматы значений. Полную проверку
//! (шаблоны хостов, конфликты портов, дубликаты) делает `from_yaml`.

use serde_json::{Value, json};

mod acme_dns;
mod dns;
mod fastcgi;
mod log_profile;
mod health;
mod http3;
mod listen_more;
mod log_forward;
mod mail;
mod rings;
mod server_socket;
mod signed;
mod ssi;
mod peers;
mod sites;
mod spoe;
mod tracing;
mod udp;
mod vrrp;

const DURATION: &str = "^[1-9][0-9]*(ms|s|m|h)$";
const SIZE: &str = "^[1-9][0-9]*(b|k|m|g)$";
const SPEED: &str = "^[1-9][0-9]*(b|k|m|g)/(s|m|h|[1-9][0-9]*(ms|s|m|h))$";
const RATE: &str = "^[1-9][0-9]*/(s|m|h) per (ip|header:[a-z0-9_.-]+)$";
const BALANCE: &str = "^(round-robin|least-conn|static-rr|random( draws [0-9]+)?|source|uri( len [0-9]+| depth [0-9]+| whole| path-only)*|first|header:[a-z0-9_.-]+|hdr\\([a-z0-9_.-]+\\)( use_domain_only)?|url_param:[^ ]+|hash .+|rdp-cookie(\\([^)]+\\))?)$";
/// `text/html`, `text/*` or `*/*`.
const CONTENT_TYPE: &str = "^(\\*/\\*|[-!#$%&'+.^_`|~0-9A-Za-z]+/(\\*|[-!#$%&'+.^_`|~0-9A-Za-z]+))$";
const TCP_BALANCE: &str = "^(round-robin|least-conn|static-rr|random( draws [0-9]+)?|source|first|hash .+|rdp-cookie(\\([^)]+\\))?)$";

/// `{from: [...]}` of `proxy_protocol` and `accept_proxy`.
fn proxy_from() -> Value {
    json!({ "type": "object", "required": ["from"], "additionalProperties": false, "properties": { "from": { "type": "array", "minItems": 1, "items": { "type": "string", "minLength": 1 }, "description": "Адреса и сети прокси перед нами (10.0.0.0/8, 192.0.2.7, unix); соединения с других адресов закрываются." } } })
}

fn address(desc: &str) -> Value {
    json!({ "type": "string", "minLength": 1, "description": desc })
}

/// Объектная форма `listen`: адрес и параметры сокета. PROXY protocol только у HTTP.
fn listen_object(web: bool) -> Value {
    let mut props = json!({
        "address": address("Адрес слушателя: :порт, IP:порт или unix:/путь."),
        "backlog": { "type": "integer", "minimum": 1, "maximum": 65535, "description": "Очередь listen(2). По умолчанию 1024." },
        "id": { "type": "integer", "minimum": 1, "maximum": 4294967295_u64, "description": "Номер слушателя в прокси (HAProxy bind id)." },
        "name": { "type": "string", "minLength": 1, "description": "Имя слушателя в статистике (HAProxy bind name)." },
        "label": { "type": "string", "minLength": 1, "description": "Надпись слушателя (HAProxy bind label)." },
        "guid_prefix": { "type": "string", "minLength": 1, "maxLength": 125, "pattern": "^[A-Za-z0-9._:-]+$", "description": "Префикс глобального имени слушателя: префикс-0 (HAProxy guid-prefix)." },
        "proto": { "enum": ["h1", "h2"], "description": "Только HTTP/1.1 (h1: без h2 в ALPN, преамбула HTTP/2 без TLS — 400) или только HTTP/2 (h2: всё, кроме преамбулы, отказ)." },
        "defer_accept": { "type": "boolean", "description": "Linux TCP_DEFER_ACCEPT: принимать, когда пришли данные." },
        "tfo": { "type": "boolean", "description": "TCP Fast Open на слушающем сокете." },
        "mss": { "type": "integer", "minimum": 88, "maximum": 65535, "description": "TCP_MAXSEG слушающего сокета (Linux)." },
        "interface": { "type": "string", "maxLength": 15, "description": "Интерфейс, SO_BINDTODEVICE (Linux, нужны права)." },
        "namespace": { "type": "string", "minLength": 1, "maxLength": 255, "description": "Сетевое пространство имён, как его называет ip netns (Linux; нужен root или CAP_SYS_ADMIN при запуске)." },
        "v4v6": { "type": "boolean", "description": "IPv4 и IPv6 на одном сокете." },
        "v6only": { "type": "boolean", "description": "Только IPv6. По умолчанию для IPv6-адресов." },
        "transparent": { "type": "boolean", "description": "IP_TRANSPARENT (Linux, нужен CAP_NET_ADMIN)." },
        "save_syn": { "enum": ["ip", "ethernet", "off"], "description": "Хранить заголовки первого пакета соединения для fc_saved_syn (Linux)." },
        "congestion_control": { "type": "string", "pattern": "^[A-Za-z0-9_-]{1,15}$", "description": "Алгоритм, который решает, как быстро слать, например bbr (HAProxy cc; Linux, FreeBSD)." },
        "tcp_md5": { "type": "string", "minLength": 1, "maxLength": 80, "description": "Пароль, которым подписан каждый пакет; остальным не отвечают (RFC 2385, HAProxy tcp-md5sig; Linux)." },
        "tcp_user_timeout": { "$ref": "#/$defs/duration" },
        "keepalive": keepalive_schema("Keep-alive принятых соединений."),
        "nolinger": { "type": "boolean", "description": "Принятые соединения закрываются сбросом." },
        "socket_stats": { "type": "boolean", "description": "У каждого адреса слушателя своя строка в show stat и на странице статистики (option socket-stats)." },
        "mode": { "type": ["string", "integer"], "pattern": "^0?[0-7]{3}$", "description": "Права на файл unix-сокета, восьмеричные. По умолчанию 660: владельцу и группе." },
        "user": { "type": ["string", "integer"], "description": "Владелец файла unix-сокета." },
        "group": { "type": ["string", "integer"], "description": "Группа файла unix-сокета." }
    });
    if web {
        props["address"] = listen_more::addresses();
        props["proxy_protocol"] = json!({ "anyOf": [{ "enum": ["accept"] }, proxy_from()], "description": "Читать заголовок PROXY protocol от клиента." });
        props["max_connections"] = count_schema("Соединений одновременно через этот listener. По умолчанию — сколько даёт limits.max_connections.");
        props["max_connections_per_second"] = count_schema("Новых соединений через этот listener за секунду. По умолчанию без предела.");
        props["alpn"] = json!({
            "description": "У HTTPS: протоколы ALPN в порядке предпочтения (HAProxy bind alpn). off — без ALPN (no-alpn). По умолчанию [h2, http/1.1].",
            "anyOf": [{ "const": "off" }, { "type": "array", "minItems": 1, "items": { "enum": ["h2", "http/1.1", "http/1.0"] } }]
        });
        props["early_data"] = json!({ "type": "boolean", "default": false, "description": "У HTTPS: клиент, который возвращается, может прислать запрос до конца рукопожатия (0-RTT, HAProxy allow-0rtt). Дальше сразу идут только безопасные методы без тела." });
        props["idle_ping"] = json!({ "$ref": "#/$defs/duration", "description": "HTTP/2: клиент, который столько молчит, получает PING; без ответа соединение закрывается (HAProxy idle-ping)." });
    }
    object(props, &["address"])
}

/// `listen.admin` в объектной форме: сокет, и TLS эндпоинта, если он нужен.
fn admin_listen_object() -> Value {
    let mut v = listen_object(false);
    v["properties"]["tls"] = object(
        json!({
            "cert": { "type": "string", "minLength": 1, "description": "PEM сертификата эндпоинта (цепочка)." },
            "key": { "type": "string", "minLength": 1, "description": "PEM ключа эндпоинта." }
        }),
        &["cert", "key"],
    );
    v["properties"]["client_auth"] = json!({ "$ref": "#/$defs/clientAuth" });
    v["properties"]["names"] = json!({
        "type": "array",
        "items": { "type": "string", "minLength": 1, "pattern": "^[^/:\\s]+$" },
        "description": "Имена, по которым эндпоинт отвечает сверх localhost и адресов (Host без порта). Без регистра."
    });
    v
}

/// Один из `listen.command_sockets` в объектной форме.
fn command_socket_object() -> Value {
    let mut v = listen_object(false);
    let own = json!({
        "mode": { "type": ["string", "integer"], "pattern": "^0?[0-7]{3}$", "description": "Права на файл unix-сокета, восьмеричные. По умолчанию 600: только владельцу." },
        "level": { "enum": ["user", "operator", "admin"], "default": "operator", "description": "Что можно тому, кто подключился: user — смотреть, operator — ещё и таблицы, соединения и ошибки, admin — всё." },
        "severity_output": { "enum": ["none", "number", "string"], "default": "none", "description": "Важность перед сообщениями команд: [3]: или [ERR]:." },
        "token": { "type": "string", "minLength": 1, "description": "Токен (не короче 24 символов) или env:ИМЯ: первой командой соединения должна быть auth <токен>." },
        "insecure": { "type": "boolean", "default": false, "description": "Разрешить порт, до которого доходят другие машины, без token." }
    });
    if let (Some(all), Value::Object(own)) = (v["properties"].as_object_mut(), own) {
        all.extend(own);
        // (It is no bind of a proxy.)
        ["id", "name", "label", "guid_prefix", "proto"].iter().for_each(|name| _ = all.remove(*name));
    }
    v
}

fn keepalive_schema(desc: &str) -> Value {
    json!({
        "description": desc,
        "anyOf": [
            { "type": "boolean" },
            {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "idle": { "$ref": "#/$defs/duration" },
                    "interval": { "$ref": "#/$defs/duration" },
                    "count": { "type": "integer", "minimum": 1, "maximum": 100 }
                }
            }
        ]
    })
}

fn object(mut props: Value, required: &[&str]) -> Value {
    // (Snippets fit into every block.)
    props["import"] = json!({ "$ref": "#/$defs/import" });
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": required,
        "properties": props,
    })
}

/// Возвращает JSON Schema v1 как текст с переводом строки в конце.
pub(crate) fn json_schema() -> String {
    let mut text = serde_json::to_string_pretty(&schema()).expect("schema serializes to JSON");
    text.push('\n');
    text
}

fn schema() -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "Конфиг UniProxy, схема v1",
        "description": "Строгий YAML 1.2. Значения yes, no, on, off — строки; логические значения только true и false. Шаблон хоста с * берите в кавычки.",
        "type": "object",
        "additionalProperties": false,
        "anyOf": [{ "required": ["sites"] }, { "required": ["tcp"] }, { "required": ["udp"] }],
        "properties": {
            "listen": { "$ref": "#/$defs/listen" },
            "tls": { "$ref": "#/$defs/globalTls" },
            "acme": acme_sections_schema(),
            "log": { "$ref": "#/$defs/log" },
            "limits": { "$ref": "#/$defs/limits" },
            "trusted_proxies": {
                "type": "array",
                "items": { "type": "string", "pattern": "^([0-9a-fA-F:.]+(/[0-9]{1,3})?|unix)$" },
                "description": "Прокси перед нами (CDN, балансировщик), чьим X-Forwarded-* верить: адреса, диапазоны и unix — все, кто подключается через unix-сокет."
            },
            "dns": dns::dns_schema(),
            "resolvers": dns::resolvers_schema(),
            "log_profiles": log_profile::log_profiles_schema(),
            "loggers": { "type": "object", "additionalProperties": { "type": "array", "minItems": 1, "items": { "type": "string", "minLength": 1 } }, "description": "Именованные списки целей syslog для log.to и do-log to." },
            "api": api_schema(),
            "server_state": server_state_schema(),
            "stats_file": { "type": "string", "minLength": 1, "description": "Файл счётчиков (HAProxy stats-file): читается при старте и пишется при плавной остановке. Относительный путь — от каталога конфигурации." },
            "http_errors": http_errors_schema(),
            "fastcgi_apps": fastcgi::apps_schema(),
            "stick_tables": stick_tables_schema(),
            "bandwidth": bandwidth_schema(),
            "rings": rings::rings_schema(),
            "log_forwards": log_forward::log_forwards_schema(),
            "mailers": mail::mailers_schema(),
            "peers": peers::peers_schema(),
            "vrrp": vrrp::vrrp_schema(),
            "run": run_schema(),
            "userlists": userlists_schema(),
            "checks": {
                "type": "object",
                "minProperties": 1,
                "description": "Проверки, которые маршруты (health: имя) и серверы (check: имя) берут по имени. Каждая — блок health.",
                "additionalProperties": { "$ref": "#/$defs/health" }
            },
            "set_vars": set_vars_schema(),
            "http_err_codes": codes_schema("Какие ответы — ошибки клиента для счётчиков: \"400-499 -404 +503\" (HAProxy http-err-codes)."),
            "http_fail_codes": codes_schema("Какие ответы — сбои сервера для счётчиков: \"+501\" (HAProxy http-fail-codes)."),
            "spoe": spoe::spoe_schema(),
            "tracing": tracing::tracing_schema(),
            "sites": sites::sites_schema(),
            "tcp": tcp_schema(),
            "udp": udp::udp_schema(),
            "snippets": { "type": "object", "additionalProperties": { "type": ["object", "array"] }, "description": "Повторяющиеся части конфига: имя и блок или список. Вставляются ключом import, ${имя} в них — аргументы." },
        },
        "$defs": {
            "duration": { "type": "string", "pattern": DURATION },
            "size": { "type": "string", "pattern": SIZE },
            "rate": { "type": "string", "pattern": RATE },
            "speed": { "type": "string", "pattern": SPEED },
            "crtStore": crt_store_schema(),
            "dnsProvider": self::acme_dns::provider(),
            "certRef": {
                "anyOf": [
                    { "type": "string", "minLength": 1, "description": "Файл PEM или каталог с ними. Ключ в том же файле или в <файл>.key." },
                    {
                        "type": "object",
                        "description": "Сертификат с ключом в другом файле.",
                        "additionalProperties": false,
                        "required": ["cert", "key"],
                        "properties": { "cert": { "type": "string", "minLength": 1 }, "key": { "type": "string", "minLength": 1 } }
                    }
                ]
            },
            "bandwidthNames": {
                "description": "Имена лимитов скорости из блока bandwidth.",
                "anyOf": [
                    { "type": "string", "pattern": "^[A-Za-z0-9_.-]{1,64}$" },
                    { "type": "array", "minItems": 1, "items": { "type": "string", "pattern": "^[A-Za-z0-9_.-]{1,64}$" } }
                ]
            },
            "spoeNames": spoe::spoe_names_schema(),
            "forwardAuth": sites::forward_auth_schema(),
            "mirror": sites::mirror_schema(),
            "replace": sites::replace_schema(),
            "visitorId": sites::visitor_id_schema(),
            "charset": sites::charset_schema(),
            "import": {
                "description": "Вставить сюда содержимое snippets: имя, { имя: { аргумент: значение } } или список.",
                "anyOf": [
                    { "type": "string" },
                    { "type": "object", "additionalProperties": { "type": "object" } },
                    { "type": "array", "minItems": 1, "items": { "anyOf": [{ "type": "string" }, { "type": "object", "additionalProperties": { "type": "object" } }] } }
                ]
            },
            "signed": signed::signed_schema(),
            "ssi": ssi::ssi_schema(),
            "traceUse": tracing::trace_use_schema(),
            "maxBody": { "description": "Наибольшее тело запроса вместо limits.max_body; off — без ограничения. Больше — ответ 413.", "anyOf": [{ "enum": ["off"] }, { "$ref": "#/$defs/size" }] },
            "balance": { "type": "string", "pattern": BALANCE },
            "tcpBalance": { "type": "string", "pattern": TCP_BALANCE },
            "address": address("Адрес: :порт, host:порт, [v6]:порт или unix:/путь."),
            "listen": listen_schema(),
            "listenAddress": address("Адрес слушателя: :порт или IP:порт, по умолчанию :80 и :443."),
            "globalTls": global_tls_schema(),
            "log": log_schema(),
            "limits": limits_schema(),
            "acls": acls_schema(),
            "site": sites::site_schema(),
            "route": sites::route_schema(),
            "fastcgiApp": fastcgi::app_schema(),
            "uwsgi": fastcgi::gateway_schema(true),
            "scgi": fastcgi::gateway_schema(false),
            "files": sites::files_schema(),
            "fastcgiUse": {
                "description": "Имя приложения из fastcgi_apps или блок приложения, объявленный здесь.",
                "oneOf": [
                    { "type": "string", "pattern": "^[A-Za-z0-9_.-]{1,64}$" },
                    { "$ref": "#/$defs/fastcgiApp" }
                ]
            },
            "captureSpec": capture_spec_schema(),
            "backends": sites::backends_schema(),
            "retryOn": sites::retry_on_schema(),
            "redispatch": sites::redispatch_schema(),
            "cookie": sites::cookie_schema(),
            "backendTls": sites::backend_tls_schema(),
            "serverSocket": server_socket::server_socket_schema(),
            "backendItem": sites::backend_item_schema(),
            "redirect": redirect_schema(),
            "statsPage": sites::stats_page_schema(),
            "health": health::health_schema(),
            "checkLink": health::check_link_schema(),
            "agent": health::agent_schema(),
            "httpTimeouts": http_timeouts_schema(),
            "headerRules": header_rules_schema(),
            "tcpListener": tcp_listener_schema(),
            "tcpRoute": tcp_route_schema(),
            "alerts": mail::alerts_schema(),
            "clientAuth": object(json!({
                "ca": { "type": "string", "minLength": 1, "description": "PEM с CA клиентских сертификатов." },
                "verify": { "enum": ["required", "optional"], "default": "required" },
                "crl": { "type": "string", "minLength": 1, "description": "PEM со списками отзыва (CRL) для этих CA." },
                "ca_names": { "type": "boolean", "default": true, "description": "Называть CA в запросе сертификата клиента (как HAProxy); false — не называть (bind no-ca-names)." },
                "ca_verify": { "type": "string", "minLength": 1, "description": "PEM с дополнительными CA для проверки цепочки клиентского сертификата (ca-verify-file)." },
                "ignore_errors": cert_errors("Ошибки сертификата клиента, с которыми его пускают (crt-ignore-err)."),
                "ignore_ca_errors": cert_errors("Ошибки CA над ним, с которыми его пускают (ca-ignore-err).")
            }), &["ca"]),
            "hash": sites::hash_schema(),
        }
    })
}

fn cert_errors(desc: &str) -> Value {
    json!({
        "description": format!("{desc} Имена OpenSSL, с X509_V_ERR_ или без, номера или all. По умолчанию никакие. Ошибку показывают ssl_c_err, ssl_c_ca_err, ssl_c_verify."),
        "anyOf": [{ "const": "all" }, { "type": "array", "minItems": 1, "items": { "type": ["string", "integer"] } }]
    })
}

fn api_schema() -> Value {
    object(json!({
        "token": { "type": "string", "description": "Токен для команд runtime API, меняющих состояние (не короче 24 символов), или env:ИМЯ." },
        "session_timeout": { "$ref": "#/$defs/duration", "description": "Сколько соединение сокета команд (listen.command_sockets) может молчать или не читать ответ (stats timeout в HAProxy). По умолчанию 10s; соединение меняет это для себя командой set timeout cli." },
        "max_payload": { "$ref": "#/$defs/size", "description": "Сколько байт команд с их данными может быть в одном запросе, от 1k до 64m (tune.cli.max-payload-size в HAProxy). По умолчанию 64k." }
    }), &[])
}

/// `server_state`: the file that keeps the state of the servers.
fn server_state_schema() -> Value {
    object(json!({
        "file": { "type": "string", "minLength": 1, "description": "Файл состояния серверов (HAProxy server-state-file). Относительный путь — от каталога конфигурации." },
        "save": { "type": "boolean", "default": true, "description": "true: процесс сам пишет файл при остановке и при перезагрузке. false: файл только читается (его пишет оператор командой show servers state)." }
    }), &["file"])
}

fn http_errors_schema() -> Value {
    json!({
        "type": "object",
        "description": "Секции страниц ошибок HAProxy (http-errors): имя → коды. Сайт импортирует секцию через errorfiles.",
        "additionalProperties": {
            "type": "object",
            "propertyNames": { "enum": ["200", "400", "401", "403", "404", "405", "407", "408", "410", "411", "413", "414", "415", "416", "421", "422", "425", "429", "431", "500", "501", "502", "503", "504"] },
            "additionalProperties": {
                "description": "Путь к файлу с полным HTTP-ответом (errorfile) или блок {loc, code} (errorloc, errorloc303).",
                "anyOf": [
                    { "type": "string", "minLength": 1 },
                    object(json!({
                        "loc": { "type": "string", "minLength": 1, "description": "Адрес для Location." },
                        "code": { "enum": [302, 303], "default": 302 }
                    }), &["loc"]),
                    object(json!({
                        "text": { "type": "string", "description": "Тело страницы (http-error string)." },
                        "content_type": { "type": "string", "minLength": 1, "description": "Content-Type страницы." },
                        "headers": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Дополнительные заголовки ответа (hdr)." }
                    }), &["text", "content_type"])
                ]
            }
        }
    })
}

fn stick_tables_schema() -> Value {
    json!({
        "type": "object",
        "description": "Stick-таблицы HAProxy для track-sc и sc_*.",
        "additionalProperties": object(json!({
            "type": { "enum": ["ip", "ipv6", "integer", "string", "binary"] },
            "len": { "type": "integer", "minimum": 1, "maximum": 1024 },
            "size": { "type": ["string", "integer"], "description": "Число записей: 100000, 100k, 1m." },
            "expire": { "$ref": "#/$defs/duration" },
            "store": { "type": "array", "items": { "type": "string" }, "description": "conn_cur, http_req_rate(10s), gpc0, ..." },
            "peers": { "type": "string", "minLength": 1, "description": "Имя секции peers, с которой таблица синхронизируется." },
            "recv_only": { "type": "boolean", "description": "Таблица только получает данные от peers: локальные изменения не отправляются (HAProxy recv-only). Нужен peers." },
            "nopurge": { "type": "boolean", "description": "Полная таблица не принимает новые ключи вместо вытеснения старых (HAProxy nopurge)." },
            "brates_factor": { "type": "integer", "minimum": 1, "maximum": 1024, "default": 1, "description": "В каких блоках скорости bytes_in_rate и bytes_out_rate уходят к peers, где на счётчик 32 бита (HAProxy brates-factor)." },
            "srvkey": { "enum": ["name", "addr"], "default": "name", "description": "Чем запись называет сервер: его именем или его нынешним адресом с портом (HAProxy srvkey)." }
        }), &["type", "size"])
    })
}

fn bandwidth_schema() -> Value {
    json!({
        "type": "object",
        "description": "Ограничения скорости. Действуют там, где их называет ключ bandwidth сайта, маршрута или TCP-листенера либо правило set-bandwidth-limit.",
        "additionalProperties": {
            "type": "object",
            "additionalProperties": false,
            "oneOf": [{ "required": ["download"] }, { "required": ["upload"] }],
            "properties": {
                "download": { "$ref": "#/$defs/speed", "description": "От сервера к клиенту, в байтах: 10m/s." },
                "upload": { "$ref": "#/$defs/speed", "description": "От клиента к серверу." },
                "per": { "type": "string", "minLength": 1, "description": "Один лимит на всех с одним ключом: src, req.hdr(x-api-key). Без per у каждого запроса или соединения свой." },
                "min_size": { "$ref": "#/$defs/size", "description": "Наименьшая порция, от 1b до 64k. По умолчанию 1460b." }
            }
        }
    })
}

fn run_schema() -> Value {
    object(json!({
        "user": { "type": "string", "description": "Пользователь после открытия портов (вместо root)." },
        "group": { "type": "string", "description": "Группа; по умолчанию основная группа user." },
        "chroot": { "type": "string", "pattern": "^/", "description": "Каталог chroot." },
        "pidfile": { "type": "string", "pattern": "^/", "description": "Файл с pid мастера: пишется при старте, удаляется при выходе." },
        "hard_stop_after": { "$ref": "#/$defs/duration", "description": "Сколько ждать соединения после SIGTERM/SIGINT, по умолчанию 30s." },
        "close_spread": { "oneOf": [{ "const": "never" }, { "$ref": "#/$defs/duration" }], "description": "За какое время закрыть соединения клиентов при остановке, равномерно; never — не закрывать самим. По умолчанию каждое закрывается со следующим ответом." },
        "cpu_map": { "enum": ["auto", "off"], "description": "auto: поток i привязывается к i-му CPU (только Linux). По умолчанию off." },
        "node": { "type": "string", "maxLength": 63, "pattern": "^[A-Za-z0-9_-]+$", "description": "Имя узла в show info, статистике и журнале. По умолчанию — имя машины." },
        "description": { "type": "string", "minLength": 1, "maxLength": 256, "description": "Описание узла в show info и статистике." },
        "max_open_files": { "type": "integer", "minimum": 1, "maximum": 10000000, "description": "Мягкий лимит открытых файлов (RLIMIT_NOFILE). По умолчанию — лимит системы." },
        "open_files_hard": { "type": "integer", "minimum": 1, "maximum": 10000000, "description": "Жёсткий лимит открытых файлов." },
        "strict_limits": { "type": "boolean", "description": "true: лимиты, которые не выставились, — ошибка запуска. По умолчанию false." },
        "anon_key": { "type": "integer", "minimum": 0, "maximum": 4294967295u64, "default": 0, "description": "Ключ set anon on без своего ключа (anonkey в HAProxy). 0 — нет." },
        "quiet": { "type": "boolean", "default": false, "description": "Рабочий процесс при старте молчит, кроме причины, по которой не стартовал (quiet в HAProxy). Предупреждения остаются в show startup-logs." },
        "zero_warning": { "type": "boolean", "default": false, "description": "Предупреждение при старте — ошибка: процесс не стартует, --check не проходит (zero-warning в HAProxy)." },
        "warn_blocked_after": { "$ref": "#/$defs/duration", "description": "Сообщать, если поток столько не возвращался к своим соединениям, от 1ms до 1s (warn-blocked-traffic-after в HAProxy). По умолчанию не сообщается." },
        "nice": { "type": "integer", "minimum": -20, "maximum": 19, "description": "Приоритет рабочего процесса с начала обслуживания, см. setpriority(2) (tune.renice.runtime в HAProxy)." },
        "nice_at_start": { "type": "integer", "minimum": -20, "maximum": 19, "description": "Приоритет на время старта: чтения файлов, сертификатов, списков (tune.renice.startup в HAProxy)." },
        "cluster_secret": { "type": "string", "description": "Общий секрет машин за одним адресом (cluster-secret в HAProxy), не короче 16 символов, или env:ИМЯ: любая из них узнаёт QUIC-токены, которые выдала другая. По умолчанию случайный." },
        "unreliable_rules": { "enum": ["notice", "warn", "ignore"], "default": "notice", "description": "Что говорить при старте о правилах, которые отказывают по образцу в пути или запросе (deny if { path_beg /x }): их легко обойти другим написанием (on-unreliable-rules в HAProxy). warn — предупреждение, для zero_warning это ошибка." },
        "proxy_v2_never_local": { "type": "boolean", "default": false, "description": "Проверка здоровья шлёт в заголовке PROXY v2 команду PROXY без адресов, а не LOCAL: для серверов, которые LOCAL не понимают (pp2-never-send-local в HAProxy)." },
        "jwt_decrypt_alg": { "type": "array", "items": { "enum": ["dir", "A128KW", "A192KW", "A256KW", "A128GCMKW", "A256GCMKW"] }, "description": "Какие алгоритмы ключа принимают конвертеры jwt_decrypt_* (jwt.decrypt_alg_list в HAProxy). По умолчанию все." },
        "jwt_decrypt_enc": { "type": "array", "items": { "enum": ["A128GCM", "A256GCM", "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512"] }, "description": "Какие шифры содержимого принимают конвертеры jwt_decrypt_* (jwt.decrypt_enc_list в HAProxy). По умолчанию все." },
        "external_checks": {
            "description": "Проверкам здоровья можно запускать программы (health.external; external-check в HAProxy). По умолчанию нельзя.",
            "anyOf": [
                { "type": "boolean" },
                object(json!({
                    "preserve_env": { "type": "boolean", "default": false, "description": "Программа получает и окружение прокси, кроме его служебных переменных." },
                    "setuid": { "type": "boolean", "default": false, "description": "Программа получает права из своего файла: setuid, capabilities (insecure-setuid-wanted в HAProxy). По умолчанию на Linux не получает." },
                    "at_once": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 32, "description": "Столько программ сразу на весь процесс, остальные ждут очереди." }
                }), &[])
            ]
        },
        "worker_id": { "type": "string", "minLength": 1, "maxLength": 127, "pattern": "^[A-Za-z0-9._:-]+$", "description": "HAProxy worker-id: идентификатор рабочего процесса, см. worker_id в выражениях. По умолчанию — UUID, сделанный при старте." },
        "mworker_max_reloads": { "type": "integer", "minimum": 0, "description": "HAProxy mworker-max-reloads: рабочий процесс, переживший столько перезагрузок, снимается жёстко (SIGKILL). 0 — без предела. По умолчанию 50." }
    }), &[])
}

fn userlists_schema() -> Value {
    json!({
        "type": "object",
        "description": "Списки пользователей для http_auth(<имя>) и http-request auth.",
        "additionalProperties": {
            "type": "object",
            "minProperties": 1,
            "additionalProperties": {
                "anyOf": [
                    { "type": "string", "description": "Хеш crypt(3): $6$, $5$ или $2b$." },
                    object(json!({
                        "password": { "type": "string" },
                        "insecure_password": { "type": "string" },
                        "groups": { "type": "array", "minItems": 1, "items": { "type": "string" } }
                    }), &[])
                ]
            }
        }
    })
}

fn tcp_schema() -> Value {
    json!({
        "type": "array",
        "description": "TCP-listener-ы.",
        "items": { "$ref": "#/$defs/tcpListener" }
    })
}

fn listen_schema() -> Value {
    object(json!({
        "http": { "anyOf": [{ "enum": ["off"] }, listen_more::addresses(), listen_object(true)] },
        "https": { "anyOf": [{ "enum": ["off"] }, listen_more::addresses(), listen_object(true)] },
        "more": listen_more::schema(listen_object(true)),
        "http3": http3::listen_schema(),
        "admin": { "anyOf": [{ "enum": ["off"] }, { "$ref": "#/$defs/listenAddress" }, admin_listen_object()] },
        "command_sockets": { "type": "array", "maxItems": 16, "description": "Сокеты с языком команд stats-сокета HAProxy: для socat, hatop, экспортёров, dataplane API.", "items": { "anyOf": [{ "$ref": "#/$defs/listenAddress" }, command_socket_object()] } },
        "acls": { "$ref": "#/$defs/acls", "description": "Именованные ACL для tcp_request и quic_initial." },
        "tcp_request": { "type": "array", "items": { "type": "string" }, "description": "Правила о клиенте до первого запроса, для http, https и http3: connection ... (только что подключился), session ... (после заголовка PROXY и рукопожатия TLS)." },
        "quic_initial": { "type": "array", "items": { "type": "string" }, "description": "Правила о первом пакете клиента HTTP/3, до рукопожатия: accept, reject, dgram-drop, send-retry." }
    }), &[])
}

/// The keys of a TLS block that say what a listener accepts.
fn with_tls_policy(mut keys: Value) -> Value {
    let policy = json!({
        "min_version": { "enum": ["1.2", "1.3"], "description": "Наименьшая версия TLS, по умолчанию \"1.2\"." },
        "max_version": { "enum": ["1.2", "1.3"], "description": "Наибольшая версия TLS, по умолчанию \"1.3\"." },
        "cipher_suites": { "type": "array", "minItems": 1, "items": { "type": "string" }, "description": "Наборы шифров TLS 1.2 и 1.3, по IANA или OpenSSL; пусто — все." },
        "cipher_order": { "enum": ["client", "server"], "default": "client", "description": "Чей первый набор из общих берётся; server — порядок cipher_suites." },
        "curves": { "type": "array", "minItems": 1, "items": { "type": "string" }, "description": "X25519, P-256, P-384; пусто — все." },
        "sigalgs": { "type": "array", "minItems": 1, "items": { "type": "string" }, "description": "Алгоритмы подписи сервера по именам OpenSSL (ECDSA+SHA256, RSA-PSS+SHA256, ed25519, …); пусто — все, что умеет rustls." },
        "client_sigalgs": { "type": "array", "minItems": 1, "items": { "type": "string" }, "description": "Алгоритмы подписи клиентских сертификатов по именам OpenSSL; пусто — все." },
        "tickets": { "type": "boolean", "default": true, "description": "Билеты сессии TLS; false — только кеш session ID." },
        "ticket_keys": { "type": "string", "description": "Файл ключей билетов (base64, по строке на ключ, 48 или 80 байт, не меньше трёх). Общий для всех процессов с этим файлом." },
        "session_lifetime": { "type": "string", "default": "5m", "description": "Срок сеанса TLS в кеше и в билете (tune.ssl.lifetime)." },
        "session_cache": { "type": "integer", "minimum": 0, "maximum": 10000000, "default": 20000, "description": "Сколько сеансов помнит кеш идентификаторов сеанса (tune.ssl.cachesize); 0 — кеша нет." },
        "certificate_compression": { "type": "boolean", "default": true, "description": "Отдавать сертификаты сжатыми (RFC 8879) тем, кто умеет их раскрыть." },
        "max_record": { "type": "integer", "minimum": 256, "maximum": 16384, "description": "Наибольшая запись TLS в байтах (tune.ssl.hard-maxrecord). По умолчанию 16384." }
    });
    if let (Value::Object(keys), Value::Object(policy)) = (&mut keys, policy) {
        keys.extend(policy);
    }
    keys
}

/// The keys of one ACME section (`acme.<name>`), with the same meaning as `tls.acme_*` without the
/// prefix.
fn acme_section_props(prefix: &str) -> Value {
    let k = |name: &str| format!("{prefix}{name}");
    let mut props = serde_json::Map::new();
    props.insert(k("email"), json!({ "type": "string", "format": "email", "description": "Почта для ACME." }));
    props.insert(k("ca"), json!({ "type": "string", "pattern": "^https://", "description": "Каталог ACME, по умолчанию Let's Encrypt." }));
    props.insert(k("challenge"), json!({ "type": "string", "enum": ["http-01", "dns-01", "tls-alpn-01"], "default": "http-01", "description": "Проверка домена, как tls.acme_challenge." }));
    props.insert(k("dns_cli"), json!({ "type": "boolean", "default": false, "description": "С dns-01: ждать acme challenge_ready." }));
    props.insert(k("dns_delay"), json!({ "type": "string", "description": "С dns-01: пауза до проверки записи." }));
    props.insert(k("dns_check"), json!({ "type": "boolean", "default": false, "description": "С dns-01: искать TXT-запись у резолверов из dns до выдачи (challenge-ready dns в HAProxy)." }));
    props.insert(k("dns_timeout"), json!({ "type": "string", "description": "Сколько ждать сигнала или записи (10m)." }));
    props.insert(k("key_curve"), json!({ "type": "string", "enum": ["P-256", "P-384"], "default": "P-256", "description": "Кривая ключа сертификата." }));
    props.insert(k("profile"), json!({ "type": "string", "pattern": "^[A-Za-z0-9_-]{1,64}$", "description": "Профиль сертификата, который просит CA." }));
    props.insert(k("provider_name"), json!({ "type": "string", "maxLength": 256, "description": "Имя провайдера DNS для внешней программы (provider-name в HAProxy); печатается с TXT-записью." }));
    props.insert(k("vars"), json!({ "type": "string", "maxLength": 256, "description": "Произвольный текст для внешней программы (acme-vars в HAProxy); печатается с TXT-записью." }));
    props.insert(k("dns_provider"), json!({ "$ref": "#/$defs/dnsProvider", "description": "С dns-01: кто пишет и убирает TXT-запись." }));
    props.insert(k("reuse_key"), json!({ "type": "boolean", "default": false, "description": "Новый сертификат с ключом прежнего (reuse-key в HAProxy)." }));
    props.insert(k("account_key"), json!({ "type": "string", "minLength": 1, "description": "Файл ключа аккаунта; создаётся, если его нет." }));
    props.insert(
        k("eab"),
        object(
            json!({
                "key_id_file": { "type": "string", "minLength": 1, "description": "Файл с ключом EAB (key id)." },
                "mac_key_file": { "type": "string", "minLength": 1, "description": "Файл с MAC-ключом EAB в base64url." },
                "mac_alg": { "type": "string", "enum": ["HS256", "HS384", "HS512"], "default": "HS256", "description": "Алгоритм MAC для привязки." }
            }),
            &["key_id_file", "mac_key_file"],
        ),
    );
    Value::Object(props)
}

/// The top-level `acme` block: named sections, each with the keys of `tls.acme_*`.
fn acme_sections_schema() -> Value {
    json!({
        "type": "object",
        "description": "Именованные секции ACME: у каждой свой аккаунт и каталог состояния. Сайт выбирает секцию через tls: {acme: NAME}.",
        "propertyNames": { "pattern": "^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$" },
        "additionalProperties": object(acme_section_props(""), &[])
    })
}

/// One `tls.crt_store` entry: a certificate that a section issues for the names given.
fn crt_store_schema() -> Value {
    object(
        json!({
            "alias": { "type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$", "description": "Имя сертификата (acme status, acme renew). По умолчанию первое имя." },
            "acme": { "type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$", "description": "Секция acme, которая выдаёт сертификат." },
            "domains": { "type": "array", "minItems": 1, "items": { "type": "string", "minLength": 1 }, "description": "DNS-имена в сертификате; первое — CN." },
            "ips": { "type": "array", "minItems": 1, "items": { "type": "string", "minLength": 2 }, "description": "IP-адреса как IP SAN (RFC 8738); у Let's Encrypt — только с профилем shortlived." },
            "keytype": { "type": "string", "enum": ["ECDSA"], "description": "Тип ключа временного сертификата (с generate_dummy)." },
            "curves": { "type": "string", "enum": ["P-256", "P-384"], "description": "Кривая временного ключа (с generate_dummy)." },
            "generate_dummy": { "type": "boolean", "default": false, "description": "Временный сертификат делается с ключом из keytype и curves." }
        }),
        &["acme"],
    )
}

fn global_tls_schema() -> Value {
    object(with_tls_policy(json!({
        "acme_email": { "type": "string", "format": "email", "description": "Почта для ACME." },
        "acme_ca": { "type": "string", "pattern": "^https://", "description": "Каталог ACME, по умолчанию Let's Encrypt." },
        "storage": { "type": "string", "description": "Каталог для аккаунта и сертификатов ACME." },
        "certs": { "type": "array", "items": { "$ref": "#/$defs/certRef" }, "description": "Файлы PEM (цепочка и ключ вместе, или рядом <файл>.key), каталоги с ними и пары {cert, key}." },
        "default_cert": { "$ref": "#/$defs/certRef", "description": "Сертификат для клиента, чьё имя не покрыто, и клиента без SNI. Файл PEM, как в certs, каталог (его первый файл) или пара {cert, key}." },
        "crt_lists": { "type": "array", "items": { "type": "string", "minLength": 1 }, "description": "Файлы crt-list: строка «файл [параметры] фильтры SNI» на сертификат. Перечитываются при перезагрузке." },
        "strict_sni": { "type": "boolean", "description": "Имя без сертификата и клиент без SNI не получают сертификат по умолчанию: рукопожатие отказывает (strict-sni в HAProxy)." },
        "issuers": { "type": "string", "description": "Каталог (или файл) с цепочками (issuers-chain-path в HAProxy): сертификат без промежуточных получает цепочку того, кто его подписал. В каждом файле сначала сам издатель, за ним те, кто выше." },
        "jwt_certs": { "type": "object", "additionalProperties": { "type": "string", "minLength": 1 }, "description": "Сертификаты и открытые ключи (PEM) для jwt_verify_cert: имя, которое может стоять в правиле или в переменной, и файл (load ... jwt on в crt-store HAProxy)." },
        "keylog": { "type": "boolean", "default": false, "description": "Правила и журнал видят ключи TLS-сессий (tune.ssl.keylog, ssl_fc_client_random, ssl_fc_session_key, ssl_fc_*_secret, ssl_bc_*): кто их прочтёт, расшифрует запись трафика. Только для отладки." },
        "key_del_ext": { "type": "boolean", "description": "Ключ foo.crt ищется как foo.key, а не foo.crt.key (ssl-load-extra-del-ext в HAProxy)." },
        "cert_options": { "type": "array", "items": object(json!({
            "cert": { "type": "string", "minLength": 1, "description": "Путь сертификата так, как он записан в certs, default_cert или у сайта." },
            "ocsp": { "type": "string", "minLength": 1, "description": "Файл ответа OCSP (DER) вместо <файл>.ocsp." },
            "issuer": { "type": "string", "minLength": 1, "description": "PEM издателя, если его нет в цепочке." },
            "ocsp_update": { "type": "boolean", "default": false, "description": "Обновлять ответ этого сертификата, даже если tls.ocsp.update выключен." }
        }), &["cert"]), "description": "OCSP отдельных сертификатов (load ... ocsp, issuer, ocsp-update в crt-store HAProxy)." },
        "acme_dns_check": { "type": "boolean", "default": false, "description": "С dns-01: проверять TXT-запись через резолверы из dns (challenge-ready dns)." },
        "acme_scheduler": { "type": "string", "enum": ["auto", "off"], "default": "auto", "description": "auto: сертификаты продлеваются сами; off: только по команде acme renew (acme.scheduler в HAProxy)." },
        "acme_dns_provider": { "$ref": "#/$defs/dnsProvider", "description": "С acme_challenge: dns-01: кто пишет и убирает TXT-запись." },
        "acme_reuse_key": { "type": "boolean", "default": false, "description": "Новый сертификат с ключом прежнего (reuse-key в HAProxy)." },
        "on_demand": self::acme_dns::on_demand(),
        "acme_provider_name": { "type": "string", "maxLength": 256, "description": "Имя провайдера DNS для внешней программы (provider-name)." },
        "acme_vars": { "type": "string", "maxLength": 256, "description": "Текст для внешней программы (acme-vars)." },
        "crt_store": { "type": "array", "items": { "$ref": "#/$defs/crtStore" }, "description": "Сертификаты, которые секция acme выдаёт на имена записи (crt-store с load ... acme в HAProxy). Пока не выдан, отдаётся временный самоподписанный." },
        "acme_profile": { "type": "string", "pattern": "^[A-Za-z0-9_-]{1,64}$", "description": "Профиль сертификата, который просит CA (draft-ietf-acme-profiles; например shortlived). Не задан — политика CA по умолчанию." },
        "acme_key_curve": { "type": "string", "enum": ["P-256", "P-384"], "default": "P-256", "description": "Кривая ключа сертификата ACME (keytype ECDSA и curves в HAProxy; там по умолчанию P-384)." },
        "acme_challenge": { "type": "string", "enum": ["http-01", "dns-01", "tls-alpn-01"], "default": "http-01", "description": "Проверка домена: http-01 (по умолчанию), dns-01 (нужен для имён с подстановкой *) или tls-alpn-01 (ответ даёт сам TLS-слушатель на 443, RFC 8737)." },
        "acme_dns_cli": { "type": "boolean", "default": false, "description": "С dns-01: ждать сигнала оператора (команда acme challenge_ready) о том, что TXT-запись создана (challenge-ready cli в HAProxy)." },
        "acme_dns_timeout": { "type": "string", "description": "Сколько ждать сигнала или записи, прежде чем отказаться (dns-timeout, 10m). Не входит в срок заказа." },
        "acme_dns_delay": { "type": "string", "description": "С dns-01: пауза после того, как TXT-запись должна быть создана, до проверки (больше нуля). С dns-01 нужна она, acme_dns_cli, acme_dns_check или acme_dns_provider." },
        "acme_account_key": { "type": "string", "minLength": 1, "description": "Файл ключа аккаунта ACME, PKCS#8 PEM, P-256; создаётся, если его нет. Не задан — account.key.pem в storage." },
        "acme_eab": object(json!({
            "key_id_file": { "type": "string", "minLength": 1, "description": "Файл с ключом EAB (key id), одна строка ASCII (eab-key-id в HAProxy)." },
            "mac_key_file": { "type": "string", "minLength": 1, "description": "Файл с MAC-ключом EAB в base64url, одна строка (eab-mac-key в HAProxy)." },
            "mac_alg": { "type": "string", "enum": ["HS256", "HS384", "HS512"], "default": "HS256", "description": "Алгоритм MAC для привязки (eab-mac-alg)." }
        }), &["key_id_file", "mac_key_file"]),
        "ocsp": object(json!({
            "update": { "type": "boolean", "default": false, "description": "Обновлять ответы OCSP, которые отдаются вместе с сертификатами (ocsp-update в HAProxy). Выключено: ни один запрос не уходит к серверу OCSP." },
            "min_delay": { "type": "string", "description": "Самое короткое время между двумя запросами для одного сертификата (5m)." },
            "max_delay": { "type": "string", "description": "Самое длинное время между двумя запросами (1h)." },
            "timeout": { "type": "string", "description": "Время на весь запрос к серверу OCSP (10s)." },
            "proxy": { "type": "string", "pattern": "^http://", "description": "http-прокси для запросов OCSP (ocsp-update.httpproxy)." }
        }), &[])
    })), &[])
}

fn log_schema() -> Value {
    object(json!({
        "access": { "type": "string", "description": "stdout, stderr, off или путь к файлу." },
        "format": log_format(&["httplog", "httpslog", "tcplog", "clf"], "Вид строк о запросах. По умолчанию default."),
        "tcp_format": log_format(&["tcplog", "clf"], "Вид строк о соединениях tcp-слушателей. По умолчанию как format, а при формате HAProxy — tcplog."),
        "error_format": log_format(&[], "Вид строк о соединениях, которые сорвались до запроса: ошибка TLS-рукопожатия или заголовка PROXY. По умолчанию короткая строка HAProxy."),
        "separate_errors": { "type": "boolean", "description": "Строки об ошибках, таймаутах, повторах и ответах 5xx уходят в targets с уровнем err, а не info (option log-separate-errors). По умолчанию false." },
        "tag": { "type": "string", "pattern": "^[A-Za-z0-9_.-]{1,32}$", "description": "Syslog-тег, по умолчанию uniproxy." },
        "targets": {
            "type": "array",
            "description": "Директивы syslog в синтаксисе HAProxy `log` без слова log, например \"udp@10.0.0.5:514 local0 info\". Каждая строка журнала доступа уходит во все цели.",
            "items": { "type": "string", "minLength": 1 }
        },
        "to": { "type": "array", "items": { "type": "string", "pattern": "^[A-Za-z0-9_.-]+$" }, "description": "Имена секций loggers: строки журнала уходят и в них тоже." },
        "send_hostname": { "type": "string", "pattern": "^[!-~]{1,255}$", "description": "Имя узла в заголовке syslog: default (run.node или имя компьютера), off (без имени) или своё имя. По умолчанию default." },
        "fields": sites::log_fields_schema(),
        "format_sd": { "type": "string", "pattern": "^\\[", "maxLength": 4096, "description": "Structured data RFC 5424 для строк в формате rfc5424, строка log-format, начинающаяся с [. Значения экранируются, клиент не может закрыть блок." }
    }), &[])
}

/// A layout of the log: ours, one of the `known` ones of HAProxy, or a log-format string.
fn log_format(known: &[&str], description: &str) -> Value {
    let names: Vec<&str> = ["default", "json"].iter().chain(known).copied().collect();
    json!({ "description": description, "anyOf": [{ "enum": names }, { "type": "string", "pattern": "%" }] })
}

fn acls_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": { "anyOf": [{ "type": "string" }, { "type": "array", "minItems": 1, "items": { "type": "string" } }] },
        "description": "Именованные ACL в синтаксисе HAProxy: условие или список, из которого подходит любое."
    })
}

fn count_schema(about: &str) -> Value {
    json!({ "type": "integer", "minimum": 1, "maximum": 10000000, "description": about })
}

fn limits_schema() -> Value {
    object(json!({
        "max_header": { "$ref": "#/$defs/size", "description": "По умолчанию 16k." },
        "max_body": { "$ref": "#/$defs/size", "description": "Без ограничения, если не задано." },
        "max_connections": count_schema("Клиентских соединений на процесс. По умолчанию 100000."),
        "max_tls_connections": count_schema("Из них с TLS. По умолчанию без отдельного предела."),
        "max_connections_per_second": count_schema("Принятых соединений за секунду. По умолчанию без предела."),
        "max_sessions_per_second": count_schema("Соединений за секунду, которые пропустили правила connection. По умолчанию без предела."),
        "max_tls_per_second": count_schema("Начатых рукопожатий TLS за секунду. По умолчанию без предела."),
        "max_compressions": count_schema("Одновременно сжимаемых ответов на процесс. По умолчанию 256."),
        "spread_connections": { "enum": ["load", "even", "off"], "description": "Как новые соединения делятся между потоками: load — потоку, у которого меньше дел (по умолчанию), even — по очереди, off — как раздало ядро." },
        "max_pipes": { "type": "integer", "minimum": 0, "maximum": 1000000, "description": "Каналов системы, через которые большие тела идут без копирования (Linux). 0 — копировать всё. По умолчанию — сколько позволяет лимит открытых файлов." },
        "streams_elasticity": { "type": "integer", "minimum": 0, "maximum": 1000000, "default": 0, "description": "Запросов одновременно у всех соединений HTTP/2 вместе, в процентах от max_connections (tune.streams-elasticity в HAProxy): чем больше клиентов, тем меньше запросов сразу разрешено новому соединению. 0: каждому http2.max_streams; иначе не меньше 100." },
        "http10_payload": { "type": "boolean", "default": false, "description": "Принимать тело у GET, HEAD и DELETE по HTTP/1.0 (h1-accept-payload-with-any-method в HAProxy). По умолчанию такой запрос получает 413: старые посредники тела не видят и приняли бы его за следующий запрос." },
        "glitches_cpu": { "type": "integer", "minimum": 0, "maximum": 100, "default": 0, "description": "Соединение, набравшее glitches_threshold нарушений, закрывать, только когда его поток занят хотя бы на столько процентов (tune.glitches.kill.cpu-usage в HAProxy). 0 — закрывать всегда." },
        "peers_max_updates": count_schema("Обновлений таблиц peers, которые одна сессия шлёт подряд (tune.peers.max-updates-at-once). По умолчанию 200."),
        "max_compression_rate": { "$ref": "#/$defs/size", "description": "Сколько байт ответов сжимать за секунду. По умолчанию без предела." },
        "max_compression_cpu": { "type": "integer", "minimum": 1, "maximum": 100, "description": "Насколько может быть занят поток, в процентах, чтобы начать сжимать ответ. По умолчанию 100." },
        "spread_checks": { "type": "integer", "minimum": 0, "maximum": 50, "description": "HAProxy spread-checks: интервалы проверок смещаются наугад на до N процентов. По умолчанию 0." },
        "max_checks": { "type": "integer", "minimum": 0, "maximum": 1000000, "default": 0, "description": "Сколько проверок здоровья идёт одновременно, остальные ждут очереди (tune.max-checks-per-thread в HAProxy). 0 — без предела." },
        "max_spread_checks": { "$ref": "#/$defs/duration", "description": "HAProxy max-spread-checks: предел между первой и последней начальной проверкой. По умолчанию без предела." },
        "header_timeout": { "$ref": "#/$defs/duration", "description": "За сколько клиент должен прислать заголовки запроса. По умолчанию 10s." },
        "keepalive_timeout": { "$ref": "#/$defs/duration", "description": "Сколько ждать следующего запроса на открытом соединении. По умолчанию 60s." },
        "handshake_timeout": { "$ref": "#/$defs/duration", "description": "За сколько клиент должен закончить рукопожатие TLS. По умолчанию как header_timeout." },
        "max_header_fields": { "type": "integer", "minimum": 1, "maximum": 32767, "description": "Полей в заголовках запроса и ответа, HTTP/1.1 и HTTP/2. По умолчанию 101." },
        "http2": http2_schema(),
        "http2_upstream": http2_upstream_schema(),
        "http3": http3::limits_schema(),
        "sockets": sockets_schema(),
        "vars": var_limits_schema()
    }), &[])
}

/// `limits.vars`
fn var_limits_schema() -> Value {
    let size = |of: &str| json!({ "anyOf": [{ "type": "integer", "minimum": 0 }, { "$ref": "#/$defs/size" }], "description": format!("Байт на {of}. 0, как и по умолчанию, — без предела.") });
    object(json!({
        "global": size("переменные всех областей вместе (HAProxy tune.vars.global-max-size)"),
        "proc": size("то же, что global: переменные процесса считаются вместе со всеми"),
        "sess": size("переменные одного соединения и его запросов"),
        "txn": size("переменные одного запроса"),
        "reqres": size("переменные req. и res. одного запроса"),
        "check": size("переменные одной проверки сервера"),
        "from_map_max": json!({ "type": "integer", "minimum": 0, "maximum": u32::MAX, "default": 100, "description": "Записей карты, которые одно правило set-vars-from-map обрабатывает (HAProxy tune.vars.from-map.max)." })
    }), &[])
}

/// `set_vars`: the variables that are there before the first request.
fn set_vars_schema() -> Value {
    let mut item = object(json!({
        "name": { "type": "string", "pattern": "^proc\\.[A-Za-z0-9_.-]+$" },
        "expr": { "type": "string", "minLength": 1, "description": "Выражение, например env(REGION)." },
        "fmt": { "type": "string", "minLength": 1, "description": "Формат журнала, например %H-%pid." }
    }), &["name"]);
    item["oneOf"] = json!([{ "required": ["expr"] }, { "required": ["fmt"] }]);
    json!({ "type": "array", "items": item, "description": "Переменные proc., заданные до первого запроса, по порядку (HAProxy set-var и set-var-fmt секции global)." })
}

/// `http_err_codes`, `http_fail_codes`
fn codes_schema(what: &str) -> Value {
    json!({ "type": "string", "pattern": "^[-+]?[0-9]", "description": what })
}

fn sockets_schema() -> Value {
    let side = json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "rcvbuf": { "$ref": "#/$defs/size", "description": "SO_RCVBUF, от 4k до 16m. По умолчанию — системный." },
            "sndbuf": { "$ref": "#/$defs/size", "description": "SO_SNDBUF, от 4k до 16m. По умолчанию — системный." },
            "notsent_lowat": { "$ref": "#/$defs/size", "description": "TCP_NOTSENT_LOWAT, только Linux. По умолчанию — системный." }
        }
    });
    object(json!({
        "client": side.clone(),
        "server": side
    }), &[])
}

fn http2_schema() -> Value {
    object(json!({
        "enabled": { "type": "boolean", "description": "false: HTTP/2 к клиентам выключен, h2 не объявляется в ALPN. По умолчанию true." },
        "max_streams": { "type": "integer", "minimum": 1, "maximum": 10000, "description": "Потоков на соединение одновременно. По умолчанию 100." },
        "initial_window": { "$ref": "#/$defs/size", "description": "Окно потока, от 64k до 1m. По умолчанию 64k." },
        "max_frame_size": { "$ref": "#/$defs/size", "description": "Наибольший принимаемый кадр, от 16k до 1m. По умолчанию 16k." },
        "header_table_size": { "$ref": "#/$defs/size", "description": "Таблица HPACK, до 64k. По умолчанию 4k." },
        "max_total_streams": { "type": "integer", "minimum": 1, "maximum": 10000000, "description": "Потоков на одно соединение, затем GOAWAY. Без ключа — без ограничения." },
        "max_resets_per_second": { "type": "integer", "minimum": 1, "maximum": 1000, "description": "RST_STREAM от клиента в секунду, сверх — соединение закрывается. По умолчанию 100." },
        "glitches_threshold": { "type": "integer", "minimum": 1, "maximum": 100000, "description": "Нарушений протокола на соединение, затем оно закрывается. По умолчанию 100." },
        "connection_window": { "$ref": "#/$defs/size", "description": "Окно соединения, от 64k до 4m: сколько данных одного клиента держит прокси. По умолчанию 1m." },
        "log_errors": { "enum": ["none", "connection", "stream"], "default": "stream", "description": "О каких ошибках клиентов HTTP/2 писать в журнал доступа: connection — о тех, что закрыли соединение, stream — ещё и о запросах, отвергнутых в своём потоке (tune.h2.log-errors в HAProxy)." },
        "websocket": { "type": "boolean", "description": "WebSocket внутри соединения HTTP/2 (RFC 8441). false: браузер открывает для него соединение HTTP/1.1. По умолчанию true." }
    }), &[])
}

fn http2_upstream_schema() -> Value {
    object(json!({
        "max_streams": { "type": "integer", "minimum": 1, "maximum": 10000, "description": "Потоков на соединение к серверу одновременно. По умолчанию 100." },
        "initial_window": { "$ref": "#/$defs/size", "description": "Окно потока, от 64k до 1m. По умолчанию 128k." },
        "connection_window": { "$ref": "#/$defs/size", "description": "Окно соединения к серверу, от 64k до 16m. По умолчанию 12800k." },
        "glitches_threshold": { "type": "integer", "minimum": 1, "maximum": 100000, "description": "Нарушений протокола на соединение с сервером. По умолчанию 1000." },
        "max_frame_size": { "$ref": "#/$defs/size", "description": "Наибольший кадр, который прокси принимает от сервера, от 16k до 16m. По умолчанию 16k." }
    }), &[])
}

fn capture_spec_schema() -> Value {
    object(json!({
        "header": { "type": "string", "pattern": "^[A-Za-z0-9_-]+$", "description": "Заголовок; без него слот объявлен (declare capture) и заполняется правилом capture ... id." },
        "cookie": { "type": "string", "pattern": "^[^=;, \\t]+$", "description": "Имя cookie: его значение из Cookie запроса и Set-Cookie ответа. Вместо header." },
        "len": { "type": "integer", "minimum": 1, "maximum": 4096 }
    }), &["len"])
}

fn redirect_schema() -> Value {
    object(json!({
        "to": { "type": "string", "pattern": "^https?://[^\\s]+$" },
        "code": { "enum": [301, 302, 303, 307, 308], "default": 302 }
    }), &["to"])
}

fn http_timeouts_schema() -> Value {
    object(json!({
        "connect": { "$ref": "#/$defs/duration", "description": "По умолчанию 5s." },
        "request": { "$ref": "#/$defs/duration", "description": "По умолчанию 30s." },
        "idle": { "$ref": "#/$defs/duration", "description": "По умолчанию 60s." },
        "queue": { "$ref": "#/$defs/duration", "description": "Ожидание в очереди, когда все бэкенды заняты. По умолчанию 5s." },
        "tarpit": { "$ref": "#/$defs/duration", "description": "Сколько держится соединение, которое tarpit задержал. По умолчанию 5s." },
        "client": { "$ref": "#/$defs/duration", "description": "Допустимое молчание клиента, пока передаются тела. По умолчанию как idle." },
        "tunnel": { "$ref": "#/$defs/duration", "description": "Допустимое молчание после смены протокола (WebSocket). По умолчанию как idle и client." },
        "client_fin": { "$ref": "#/$defs/duration", "description": "То же для клиента, которому в туннеле больше ничего не пришлют. По умолчанию как до того." },
        "server_fin": { "$ref": "#/$defs/duration", "description": "То же для сервера." },
        "client_independent": { "type": "boolean", "default": false, "description": "Молчание клиента считается только по тому, что он прислал: отправленное ему ожидание не продлевает (option independent-streams)." },
        "server_independent": { "type": "boolean", "default": false, "description": "То же для сервера. Долгая загрузка на молчащий сервер тогда обрывается." }
    }), &[])
}

fn header_rules_schema() -> Value {
    object(json!({
        "set": { "type": "object", "additionalProperties": { "type": "string" } },
        "remove": { "type": "array", "items": { "type": "string" } }
    }), &[])
}

fn tcp_tls_schema() -> Value {
    let mut v = object(with_tls_policy(json!({
        "cert": { "type": "string", "minLength": 1, "description": "Файл PEM (или каталог: его первый файл) для клиента, чьё имя не покрыто certs, и клиента без SNI. Без cert им отказ." },
        "key": { "type": "string", "minLength": 1, "description": "Ключ cert, если он не в том же файле и не в <файл>.key." },
        "certs": { "type": "array", "minItems": 1, "items": { "$ref": "#/$defs/certRef" }, "description": "Файлы PEM, каталоги с ними и пары {cert, key}; клиент получает сертификат по имени." },
        "alpn": { "type": "array", "minItems": 1, "items": { "type": "string", "minLength": 1, "maxLength": 255 }, "description": "Протоколы ALPN в порядке предпочтения, например [imap]." },
        "client_auth": { "$ref": "#/$defs/clientAuth" },
        "crt_lists": { "type": "array", "items": { "type": "string", "minLength": 1 }, "description": "Файлы crt-list, как в tls.crt_lists." },
        "strict_sni": { "type": "boolean", "description": "Как tls.strict_sni: без имени в строках и без SNI рукопожатие отказывает." }
    })), &[]);
    v["anyOf"] = json!([{ "required": ["cert"] }, { "required": ["certs"] }, { "required": ["crt_lists"] }]);
    v["description"] = json!("Слушатель заканчивает TLS сам. Версии, шифры, кривые и билеты — как в верхнем tls, если не сказано иное.");
    v
}

fn tcp_listener_schema() -> Value {
    let mut v = object(json!({
        "listen": { "anyOf": [{ "$ref": "#/$defs/address" }, listen_object(false)] },
        "alerts": { "$ref": "#/$defs/alerts", "description": "Письма о смене состояния серверов этого listener-а." },
        "to": { "$ref": "#/$defs/backends" },
        "return": { "type": "string", "maxLength": 65536, "description": "Вместо to: каждый клиент получает этот текст, и соединение закрывается. С %[...] — формат журнала." },
        "pass": { "type": "string", "minLength": 1, "description": "Вместо to: соединение получает свой же адрес HTTP: http, https или имя из listen.more." },
        "balance": { "$ref": "#/$defs/tcpBalance" },
        "health": { "$ref": "#/$defs/health", "description": "По умолчанию проверка соединением (type: tcp)." },
        "timeouts": object(json!({
            "connect": { "$ref": "#/$defs/duration" },
            "idle": { "$ref": "#/$defs/duration", "description": "Допустимое молчание сервера, и клиента, если у него нет своего client." },
            "client": { "$ref": "#/$defs/duration", "description": "Допустимое молчание клиента." },
            "client_fin": { "$ref": "#/$defs/duration", "description": "То же для клиента, которому больше ничего не пришлют." },
            "server_fin": { "$ref": "#/$defs/duration", "description": "То же для сервера." },
            "client_independent": { "type": "boolean", "default": false, "description": "Молчание клиента считается только по тому, что он прислал (option independent-streams)." },
            "server_independent": { "type": "boolean", "default": false, "description": "То же для сервера." },
            "queue": { "$ref": "#/$defs/duration" }
        }), &[]),
        "tls": tcp_tls_schema(),
        "backend_tls": { "$ref": "#/$defs/backendTls" },
        "server_socket": { "$ref": "#/$defs/serverSocket" },
        "acls": { "$ref": "#/$defs/acls" },
        "tcp_request": { "type": "array", "items": { "type": "string" }, "description": "Правила tcp-request: connection ..., session ..., content ..., inspect-delay 5s." },
        "tcp_response": { "type": "array", "items": { "type": "string" }, "description": "Правила tcp-response content ... и inspect-delay 5s: что делать с первыми байтами сервера до того, как они пойдут клиенту." },
        "stick": { "type": "array", "items": { "type": "string" }, "description": "Строки stick без слова: match, on, store-request (ключ из клиента: src, dst, req.payload, req.ssl_sni ...). store-response в TCP не поддержан." },
        "use_server": { "type": "array", "items": { "type": "string" }, "description": "Строки «имя [if|unless условие]»: сервер по имени бэкенда для соединения, которое подходит под условие." },
        "force_persist": { "type": "array", "items": { "type": "string", "pattern": "^(if|unless) " }, "description": "Условия, при которых сервер из use_server и stick берётся даже недоступный." },
        "persist": { "type": "boolean", "default": false, "description": "option persist: сервер из use_server и stick берётся даже если он недоступен." },
        "redispatch": { "$ref": "#/$defs/redispatch", "description": "option redispatch: на повторе уйти с закреплённого сервера." },
        "persist_rdp_cookie": { "anyOf": [{ "type": "boolean" }, { "type": "string", "pattern": "^[A-Za-z0-9_-]+$" }], "description": "persist rdp-cookie(<имя>): сервер, названный RDP-cookie клиента (адрес и порт), берётся даже если он недоступен. true — имя msts." },
        "hash": { "$ref": "#/$defs/hash", "description": "Для balance hash и rdp-cookie: hash-type, hash-balance-factor." },
        "allbackups": { "type": "boolean", "default": false, "description": "allbackups: все резервные серверы принимают клиентов, а не только первый свободный." },
        "server_state": { "type": "string", "description": "Откуда читается состояние серверов пула при старте: global, off или путь к файлу состояния." },
        "fullconn": { "type": "integer", "minimum": 1, "description": "Нагрузка, при которой серверы с minconn доходят до max_connections. Без неё: 10 % от max_connections слушателя." },
        "accept_proxy": { "anyOf": [{ "type": "boolean" }, proxy_from()], "description": "Читать заголовок PROXY protocol от клиента. По умолчанию false." },
        "name": { "type": "string", "pattern": "^[A-Za-z0-9_.-]{1,64}$", "description": "Как track других серверов называет серверы самого слушателя (to)." },
        "id": { "type": "integer", "minimum": 1, "maximum": 4294967295_u64, "description": "Номер прокси (HAProxy id). Уникален во всей конфигурации; без него выдаётся по порядку с 2, пропуская записанные." },
        "guid": { "type": "string", "minLength": 1, "maxLength": 127, "pattern": "^[A-Za-z0-9._:-]+$", "description": "Глобальное имя (HAProxy guid). Уникально во всей конфигурации: и у серверов, и у прокси, и у слушателей." },
        "bandwidth": { "$ref": "#/$defs/bandwidthNames" },
        "spoe": { "$ref": "#/$defs/spoeNames" },
        "send_proxy": { "enum": ["off", "v1", "v2"], "description": "Отправлять серверам заголовок PROXY protocol; у сервера может быть свой send_proxy. По умолчанию off." },
        "max_connections": count_schema("Максимум одновременных соединений. По умолчанию 100000."),
        "max_connections_per_second": count_schema("Новых соединений за секунду, которые пропустили правила connection. По умолчанию без предела."),
        "retries": { "type": "integer", "minimum": 0, "maximum": 10, "description": "Повторы подключения к другим бэкендам при ошибке. По умолчанию 3." },
        "abort_on_close": { "type": "boolean", "default": false, "description": "Клиент, закрывший свою сторону раньше, чем получил сервер, снимается с очереди." },
        "log": { "anyOf": [{ "type": "boolean" }, sites::site_log_schema()], "description": "Писать соединения в журнал доступа: true, false (no log), global или блок журнала слушателя, как у сайта. По умолчанию true." },
        "dontlog_normal": { "type": "boolean", "description": "Не писать соединения, которые закончились хорошо (option dontlog-normal)." },
        "dontlog_null": { "type": "boolean", "description": "Не писать соединения, по которым клиент не прислал ни байта (option dontlognull)." },
        "routes": { "type": "array", "items": { "$ref": "#/$defs/tcpRoute" }, "description": "Маршруты к своим пулам серверов: первый, чьё условие if выполнено, берёт соединение; без совпадения — пул листенера (to)." }
    }), &["listen"]);
    v["anyOf"] = json!([{ "required": ["to"] }, { "required": ["return"] }, { "required": ["pass"] }, { "required": ["routes"] }]);
    v
}

/// A route: a condition and its own pool. The keys it does not set are the listener's.
fn tcp_route_schema() -> Value {
    const POOL: &[&str] = &[
        "to", "return", "pass", "balance", "hash", "health", "backend_tls", "server_socket", "stick", "use_server", "force_persist", "persist", "redispatch",
        "allbackups", "fullconn", "persist_rdp_cookie", "send_proxy", "retries", "abort_on_close", "alerts", "server_state",
    ];
    let listener = tcp_listener_schema();
    let mut props = serde_json::Map::new();
    if let Some(all) = listener["properties"].as_object() {
        for (key, value) in all {
            if POOL.contains(&key.as_str()) {
                props.insert(key.clone(), value.clone());
            }
        }
    }
    props.insert("name".into(), json!({ "type": "string", "minLength": 1, "description": "Имя маршрута: без пробелов, уникально в листенере. В статистике: <листенер>/<имя>." }));
    props.insert("id".into(), json!({ "type": "integer", "minimum": 1, "maximum": 4294967295_u64, "description": "Номер прокси (HAProxy id). Уникален во всей конфигурации." }));
    props.insert("guid".into(), json!({ "type": "string", "minLength": 1, "maxLength": 127, "pattern": "^[A-Za-z0-9._:-]+$", "description": "Глобальное имя (HAProxy guid). Уникально во всей конфигурации." }));
    props.insert("by_name".into(), json!({ "enum": [true, false, "only"], "description": "Формат use_route другого маршрута может назвать этот; only — и сам по себе он не выбирается." }));
    props.insert("use_route".into(), json!({ "type": "string", "minLength": 1, "description": "Вместо to: соединение берёт пул маршрута с этим именем (или формат %[...] для маршрутов с by_name)." }));
    props.insert("if".into(), json!({ "type": "string", "minLength": 1, "description": "Условие ACL-выражением, например \"{ req.ssl_sni -i mail.example.com }\". Без него маршрут подходит всем." }));
    props.insert("unless".into(), json!({ "type": "string", "minLength": 1, "description": "Условие наоборот: маршрут подходит, если оно не выполняется. Вместе с if нельзя." }));
    props.insert(
        "timeouts".into(),
        object(
            json!({
                "connect": { "$ref": "#/$defs/duration" },
                "idle": { "$ref": "#/$defs/duration", "description": "Допустимое молчание сервера этого маршрута." },
                "queue": { "$ref": "#/$defs/duration" },
                "server_fin": { "$ref": "#/$defs/duration", "description": "То же для сервера." },
                "server_independent": { "type": "boolean", "default": false, "description": "Молчание сервера считается только по тому, что он прислал (option independent-streams)." }
            }),
            &[],
        ),
    );
    let mut v = object(Value::Object(props), &[]);
    v["oneOf"] = json!([{ "required": ["to"] }, { "required": ["return"] }, { "required": ["pass"] }, { "required": ["use_route"] }]);
    v
}

